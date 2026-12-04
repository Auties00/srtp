package com.github.auties00.srtp;

import com.github.auties00.srtp.internal.CtrCipher;
import com.github.auties00.srtp.internal.F8Cipher;
import com.github.auties00.srtp.internal.GcmCipher;
import com.github.auties00.srtp.internal.HmacAuthenticator;
import com.github.auties00.srtp.internal.SessionKeys;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.util.Arrays;

/**
 * The state shared by the RTP and RTCP crypto contexts: the synchronization source, the policy, the current
 * session keys, and the cipher and authenticator instances built from them. It also holds the reusable
 * initialization-vector, tag and staging buffers, so that the transforms allocate nothing on the hot path
 * beyond what the JDK's AES-GCM and AES-CTR initialization allocates internally.
 *
 * <p>When the key-derivation rate is zero, the case for every standard SDES and DTLS-SRTP session, the keys
 * are derived once and the engines are built once. A non-zero rate makes the keys change over time: as the
 * packet index crosses a {@code rate}-packet boundary the engines of the new interval are derived and used
 * (RFC 3711 section 4.3.1).
 *
 * <p>An incoming packet names its index before it is authenticated, so with a non-zero rate the context keeps the
 * engines of the interval of the last packet it authenticated or protected, the committed interval, and those of a
 * few other intervals it derived for incoming packets. A packet in another interval is checked with that interval's
 * engines, derived once and cached, and moves the committed interval only once it authenticates: a forged packet
 * neither disturbs the engines of the genuine stream nor makes a cached interval derive again. The intervals next to
 * the committed one, the ones a genuine stream crosses into or reorders back from, stay cached while the others are
 * evicted least recently used first.
 *
 * <p>Deriving the engines of an interval that is neither cached nor next to the committed one costs far more than
 * checking a tag, and an incoming packet can name any of thousands of such intervals before it authenticates. Those
 * derivations are therefore rationed: each spends one of at most {@value #FAR_DERIVATION_BUDGET} credits, every
 * packet that authenticates or is protected earns one back, and every {@value #FAR_DERIVATION_REFILL} incoming
 * packets earn one more, so a genuine stream that jumps far ahead after a credit-draining flood still gets through.
 * An incoming packet whose interval cannot be derived is refused as unauthenticated.
 *
 * <p>A context is bound to a single stream and is not thread-safe.
 */
abstract sealed class BaseSrtpCryptoContext permits SrtpCryptoContext, SrtcpCryptoContext {
    private static final int MIN_STAGING = 2048;

    /** The source; changed only by {@link #rebind(long)}, before the context is shared. */
    long ssrc;
    final SrtpPolicy policy;
    final int tagLength;
    final long keyDerivationRate;

    /** The number of other key-derivation intervals whose engines a context with a non-zero rate keeps. */
    static final int CACHED_INTERVALS = 4;

    private final byte[] masterKey;
    private final byte[] masterSalt;

    /** The engines of the interval of the last packet authenticated or protected. */
    private IntervalEngines committed;
    /** The engines the transforms use: the committed ones, or those of a cached interval being tried. */
    private IntervalEngines active;
    /** The engines of other intervals, {@code null} entries unused; {@code null} when the rate is zero. */
    private final IntervalEngines[] cached;
    /** Stamps the cached engines at each use, so that the least recently used can be evicted. */
    private long useClock;
    /** The number of session-key derivations made after construction; for tests only. */
    int derivations;

    /** The most credits for deriving the engines of a far interval for an incoming packet a context holds. */
    static final int FAR_DERIVATION_BUDGET = 8;
    /** The number of incoming packets, authentic or not, that earn one far-derivation credit. */
    static final int FAR_DERIVATION_REFILL = 64;
    /** The credits left for deriving far intervals for incoming packets, at most {@link #FAR_DERIVATION_BUDGET}. */
    private int farDerivationCredits = FAR_DERIVATION_BUDGET;
    /** The incoming packets seen since the last credit {@link #FAR_DERIVATION_REFILL} of them earned. */
    private int inboundSinceRefill;

    /** The session salt, copied so that closing the factory that derived it cannot change it under the context. */
    byte[] salt;
    CtrCipher ctrCipher;
    GcmCipher gcmCipher;
    F8Cipher f8Cipher;
    HmacAuthenticator hmac;

    /** Reusable 16-byte initialization vector; AES-GCM uses only the first twelve bytes. */
    final byte[] iv = new byte[16];
    /** Reusable scratch for the locally computed authentication tag during verification. */
    final byte[] computedTag = new byte[20];

    /**
     * The eviction epoch of the {@link SrtpTransformer} that holds the context, at the last packet it transformed;
     * written by the thread driving the source, read when the transformer evicts.
     */
    long lastUse;

    /** Whether a {@link SrtpTransformer} created the context to protect, which makes it exempt from eviction. */
    boolean protecting;

    /** {@link #use}: no thread is unprotecting a packet with the context and it is still in its transformer's table. */
    private static final int IDLE = 0;
    /** {@link #use}: a thread is unprotecting a packet with the context. */
    private static final int BUSY = 1;
    /** {@link #use}: the transformer evicted the context; it never transforms again. */
    private static final int RETIRED = 2;

    /** How many times {@link #enter()} spins on a busy context before it yields its thread. */
    private static final int SPINS_BEFORE_YIELD = 64;

    private static final VarHandle USE;

    static {
        try {
            USE = MethodHandles.lookup().findVarHandle(BaseSrtpCryptoContext.class, "use", int.class);
        } catch (ReflectiveOperationException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    /**
     * Whether a thread is unprotecting a packet with the context, or the transformer that held it evicted it:
     * {@link #IDLE}, {@link #BUSY} or {@link #RETIRED}. An eviction can only retire an idle context, so the replay
     * state it keeps includes every index the context accepted, and an unprotect never runs on a retired one.
     */
    @SuppressWarnings("unused")
    private volatile int use;

    /**
     * Claims the context for unprotecting one packet, waiting while another thread holds it.
     *
     * @return {@code true} once claimed, {@code false} if the transformer evicted the context, which must then not be
     * used: the caller looks the source up again
     */
    final boolean enter() {
        for (var spins = 0; ; spins++) {
            var state = (int) USE.getAcquire(this);
            if (state == RETIRED) {
                return false;
            }
            if (state == IDLE && USE.compareAndSet(this, IDLE, BUSY)) {
                return true;
            }
            if (spins < SPINS_BEFORE_YIELD) {
                Thread.onSpinWait();
            } else {
                Thread.yield();
            }
        }
    }

    /** Releases a context claimed by {@link #enter()}, publishing the replay state the unprotect left. */
    final void exit() {
        USE.setRelease(this, IDLE);
    }

    /**
     * Retires the context for eviction if no thread is unprotecting with it.
     *
     * @return whether the context was idle and is now retired; a retired context's replay state is final
     */
    final boolean retire() {
        return USE.compareAndSet(this, IDLE, RETIRED);
    }

    /** Returns a context retired by {@link #retire()} to use, when its eviction is abandoned. */
    final void unretire() {
        USE.setRelease(this, IDLE);
    }

    /** {@return whether the transformer that held the context evicted it} */
    final boolean retired() {
        return (int) USE.getAcquire(this) == RETIRED;
    }

    /** The array a packet held in a direct buffer is transformed in, grown on demand. */
    private byte[] staging = new byte[0];
    /** The packet over {@link #staging}, recreated when the array grows. */
    private SrtpPacket stagingPacket = new SrtpPacket(staging, 0, 0);

    BaseSrtpCryptoContext(long ssrc, SrtpPolicy policy, SessionKeys initialKeys,
                          byte[] masterKey, byte[] masterSalt, long keyDerivationRate) {
        this.ssrc = ssrc;
        this.policy = policy;
        this.tagLength = policy.authenticationTagLength();
        this.keyDerivationRate = keyDerivationRate;
        // the master material is retained only when it is needed to re-derive keys over time
        this.masterKey = keyDerivationRate == 0 ? null : masterKey.clone();
        this.masterSalt = keyDerivationRate == 0 ? null : masterSalt.clone();
        this.cached = keyDerivationRate == 0 ? null : new IntervalEngines[CACHED_INTERVALS];
        this.committed = buildEngines(0, initialKeys);
        activate(committed);
    }

    /** The salt, ciphers and authenticator built from the session keys of one key-derivation interval. */
    private static final class IntervalEngines {
        final long interval;
        final byte[] salt;
        final CtrCipher ctrCipher;
        final GcmCipher gcmCipher;
        final F8Cipher f8Cipher;
        final HmacAuthenticator hmac;
        /** The value of the owning context's use clock at the last use, for least-recently-used eviction. */
        long lastUse;

        IntervalEngines(long interval, byte[] salt, CtrCipher ctrCipher, GcmCipher gcmCipher, F8Cipher f8Cipher,
                        HmacAuthenticator hmac) {
            this.interval = interval;
            this.salt = salt;
            this.ctrCipher = ctrCipher;
            this.gcmCipher = gcmCipher;
            this.f8Cipher = f8Cipher;
            this.hmac = hmac;
        }

        /** Wipes the salt, the ciphers' keys and the authenticator's keyed state. */
        void destroy() {
            Arrays.fill(salt, (byte) 0);
            if (ctrCipher != null) {
                ctrCipher.destroy();
            }
            if (gcmCipher != null) {
                gcmCipher.destroy();
            }
            if (f8Cipher != null) {
                f8Cipher.destroy();
            }
            if (hmac != null) {
                hmac.destroy();
            }
        }
    }

    private IntervalEngines buildEngines(long interval, SessionKeys sessionKeys) {
        return new IntervalEngines(
                interval,
                sessionKeys.salt().clone(),
                policy.encryption() == SrtpPolicy.Encryption.AES_CTR
                        ? new CtrCipher(sessionKeys.encryptionKey()) : null,
                policy.encryption() == SrtpPolicy.Encryption.AES_GCM
                        || policy.authentication() == SrtpPolicy.Authentication.AES_GCM
                        ? new GcmCipher(sessionKeys.encryptionKey()) : null,
                policy.encryption() == SrtpPolicy.Encryption.AES_F8
                        ? new F8Cipher(sessionKeys.encryptionKey(), sessionKeys.salt()) : null,
                policy.authentication() == SrtpPolicy.Authentication.HMAC_SHA1
                        ? new HmacAuthenticator(sessionKeys.authenticationKey(), tagLength) : null);
    }

    /** Makes the transforms use the given engines. */
    private void activate(IntervalEngines engines) {
        active = engines;
        salt = engines.salt;
        ctrCipher = engines.ctrCipher;
        gcmCipher = engines.gcmCipher;
        f8Cipher = engines.f8Cipher;
        hmac = engines.hmac;
    }

    /**
     * Selects the engines of the interval of an outgoing packet's {@code index} and commits that interval, since
     * the index of a packet this context protects needs no authentication. A no-op when the rate is zero.
     */
    final void selectInterval(long index) {
        if (keyDerivationRate == 0) {
            return;
        }
        activate(engines(Long.divideUnsigned(index, keyDerivationRate), false));
        commitInterval();
    }

    /**
     * Selects the engines of the interval of an incoming packet's {@code index}, read from the packet before it is
     * authenticated, without committing it: the committed interval moves only through {@link #commitInterval()},
     * once the packet authenticates. A no-op when the rate is zero.
     *
     * @return {@code false} if the interval is far from the committed one, not cached, and no derivation credit is
     * left, so the packet cannot be checked and is refused as unauthenticated; {@code true} otherwise
     */
    final boolean selectInboundInterval(long index) {
        if (keyDerivationRate == 0) {
            return true;
        }
        if (++inboundSinceRefill >= FAR_DERIVATION_REFILL) {
            inboundSinceRefill = 0;
            earnFarDerivationCredit();
        }
        var engines = engines(Long.divideUnsigned(index, keyDerivationRate), true);
        if (engines == null) {
            return false;
        }
        activate(engines);
        return true;
    }

    /** Adds one far-derivation credit, up to {@link #FAR_DERIVATION_BUDGET}. */
    private void earnFarDerivationCredit() {
        if (farDerivationCredits < FAR_DERIVATION_BUDGET) {
            farDerivationCredits++;
        }
    }

    /**
     * Commits the interval of the engines in use, once the packet transformed with them was protected or
     * authenticated; the previously committed engines stay cached. A no-op when the rate is zero.
     */
    final void commitInterval() {
        if (keyDerivationRate == 0) {
            return;
        }
        earnFarDerivationCredit();
        if (active == committed) {
            return;
        }
        for (var slot = 0; slot < cached.length; slot++) {
            if (cached[slot] == active) {
                committed.lastUse = ++useClock;
                cached[slot] = committed;
                break;
            }
        }
        committed = active;
    }

    /**
     * {@return the engines of {@code interval}}: the committed ones, cached ones, or ones derived now into an unused
     * slot or else the slot of the least recently used interval that is not next to the committed one; {@code null}
     * when {@code inbound} and the interval, neither cached nor next to the committed one, has no credit left to be
     * derived
     */
    private IntervalEngines engines(long interval, boolean inbound) {
        if (interval == committed.interval) {
            return committed;
        }
        for (var engines : cached) {
            if (engines != null && engines.interval == interval) {
                engines.lastUse = ++useClock;
                return engines;
            }
        }
        if (inbound && interval != committed.interval - 1 && interval != committed.interval + 1) {
            if (farDerivationCredits == 0) {
                return null;
            }
            farDerivationCredits--;
        }
        var victim = -1;
        for (var slot = 0; slot < cached.length; slot++) {
            var candidate = cached[slot];
            if (candidate == null) {
                victim = slot;
                break;
            }
            var adjacent = candidate.interval == committed.interval - 1
                    || candidate.interval == committed.interval + 1;
            if (!adjacent && (victim < 0 || candidate.lastUse < cached[victim].lastUse)) {
                victim = slot;
            }
        }
        // at most two cached intervals are next to the committed one, so with four slots a victim always exists
        if (cached[victim] != null) {
            cached[victim].destroy();
        }
        derivations++;
        var keys = deriveSessionKeys(masterKey, masterSalt, policy, interval);
        IntervalEngines engines;
        try {
            engines = buildEngines(interval, keys);
        } finally {
            keys.destroy();
        }
        engines.lastUse = ++useClock;
        cached[victim] = engines;
        return engines;
    }

    /**
     * Wipes the key material of every interval the context holds, and the master key and salt it keeps under a
     * non-zero key-derivation rate. The context cannot transform a packet afterwards.
     */
    final void destroy() {
        committed.destroy();
        if (cached != null) {
            for (var engines : cached) {
                if (engines != null) {
                    engines.destroy();
                }
            }
        }
        if (masterKey != null) {
            Arrays.fill(masterKey, (byte) 0);
            Arrays.fill(masterSalt, (byte) 0);
        }
    }

    /**
     * Binds the context to another source, with the per-source state of a new context: no packet seen, an empty
     * replay window, rollover counter or index zero. The keys and engines are kept, since the session keys of an
     * interval do not depend on the source (RFC 3711 section 4.3.1); with a non-zero rate the committed interval
     * moves with the first packet of the new source that authenticates.
     */
    final void rebind(long ssrc) {
        this.ssrc = ssrc;
        resetStream();
    }

    /** Forgets the per-source state, as if no packet had been transformed. */
    abstract void resetStream();

    /**
     * {@return the highest index this context authenticated or protected, the 48-bit SRTP index or the 31-bit
     * SRTCP index, or -1 before the first packet}
     */
    abstract long retiredIndex();

    /**
     * {@return the 64 most recent indices of the replay window, bit {@code n} set when the index {@code n} below
     * {@link #retiredIndex()} was seen}
     */
    abstract long retiredWindow();

    /**
     * Resumes the per-source state a context of this source had when it was evicted, as {@link #retiredIndex()} and
     * {@link #retiredWindow()} returned it, so the source keeps its rollover counter and refuses the indices it already
     * saw; an index more than 64 below the highest one, which a window wider than 64 kept, is refused as a replay. Called after
     * {@link #rebind(long)}.
     */
    abstract void resumeStream(long index, long window);

    /** Derives the session keys for the given interval, using the RTP or RTCP labels as appropriate. */
    abstract SessionKeys deriveSessionKeys(byte[] masterKey, byte[] masterSalt, SrtpPolicy policy,
                                           long interval);

    /**
     * Copies a packet held in a direct buffer into the staging array, with room for {@code extra} more bytes or
     * the packet's own spare room if that is smaller, and returns the array-backed packet to transform.
     */
    final SrtpPacket stageIn(SrtpPacket direct, int extra) {
        var length = direct.length();
        var room = Math.min(extra, direct.tailroom());
        var needed = length + room;
        if (staging.length < needed) {
            staging = new byte[Math.max(needed, Math.max(MIN_STAGING, staging.length * 2))];
            stagingPacket = new SrtpPacket(staging, 0, 0);
        }
        direct.directBuffer().get(direct.offset(), staging, 0, length);
        stagingPacket.restage(length, needed);
        return stagingPacket;
    }

    /** Copies a transformed staging packet back into the direct buffer it was staged from. */
    final void stageOut(SrtpPacket direct, SrtpPacket staged) {
        // the limit moves first: an absolute put must stay below it
        direct.setLength(staged.length());
        direct.directBuffer().put(direct.offset(), staging, 0, staged.length());
    }

    /** {@return the synchronization source this context is bound to} */
    public final long ssrc() {
        return ssrc;
    }

    /** {@return the policy this context enforces} */
    public final SrtpPolicy policy() {
        return policy;
    }

    /**
     * {@return the number of bytes {@code protect} appends to a packet}
     *
     * <p>This is the authentication tag for SRTP, and the tag plus the index word for SRTCP. It depends only
     * on the policy, so it can be computed once and used to size buffers up front: if a {@link SrtpPacket}'s
     * backing store has at least this many spare bytes after the packet, protection transforms it entirely in
     * place, without reallocating.
     */
    public abstract int protectionOverhead();
}
