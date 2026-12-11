import java.math.BigInteger
import java.security.SecureRandom

/** Factoring strategies available to [RsaAttack.breakKey]. */
enum class FactorMethod(val displayName: String) {
    TRIAL_DIVISION("Trial division (brute force)"),
    FERMAT("Fermat (primes close together)"),
    POLLARD_RHO("Pollard's rho (general purpose)"),
    POLLARD_P_MINUS_1("Pollard's p-1 (smooth p-1)"),
}

/** Outcome of one factoring attempt, with the work it took. */
sealed interface FactorResult {
    val attempts: Long
    val elapsedMillis: Long

    data class Found(
        val p: BigInteger,
        val q: BigInteger,
        override val attempts: Long,
        override val elapsedMillis: Long,
    ) : FactorResult

    data class GaveUp(
        override val attempts: Long,
        override val elapsedMillis: Long,
        val reason: String,
    ) : FactorResult
}

/** Result of a full attack: how the modulus split and the private key derived from it. */
data class BreakOutcome(
    val method: FactorMethod,
    val factorResult: FactorResult,
    val privateKey: RsaPrivateKey?,
)

/** Result of the common-modulus attack, which never needs to factor n. */
sealed interface CommonModulusResult {
    data class Recovered(
        val message: BigInteger,
        val bezoutA: BigInteger,
        val bezoutB: BigInteger,
    ) : CommonModulusResult

    /** gcd(c, n) shared a factor with n: the "ciphertext" itself leaks the key. */
    data class FactorLeaked(val factor: BigInteger) : CommonModulusResult

    data class Failed(val reason: String) : CommonModulusResult
}

/**
 * Educational cryptanalysis of textbook RSA.
 *
 * The factoring methods take only the public modulus n, exactly like a real
 * attacker would. They are deliberately budgeted: they either return a factor
 * or give up cleanly, so big moduli demonstrate their security instead of
 * hanging the program.
 *
 * The "extra data" attacks recover the plaintext without factoring at all:
 * [bruteForceMessageRange] needs a small message space, [integerRootAttack]
 * needs m^e < n (no padding), and [commonModulusAttack] needs two ciphertexts
 * of the same message under different exponents.
 */
object RsaAttack {

    private val TWO = BigInteger.valueOf(2)
    private const val MAX_SMOOTHNESS_BOUND = 10_000_000L

    /** One rho run: the factor (null when it failed) and the steps it consumed. */
    private data class RhoProgress(val factor: BigInteger?, val steps: Long)

    /** Bezout coefficients: divisor = gcd(a, b) = a * x + b * y. */
    private data class Bezout(val divisor: BigInteger, val x: BigInteger, val y: BigInteger)

    /**
     * Factors [publicKey]'s modulus with [method] and derives the matching private key.
     * [budget] is method-specific: the largest divisor to test, the iteration limit,
     * or the smoothness bound for Pollard's p-1.
     */
    fun breakKey(
        publicKey: RsaPublicKey,
        method: FactorMethod,
        budget: Long = 1_000_000L,
    ): BreakOutcome {
        val factorResult = when (method) {
            FactorMethod.TRIAL_DIVISION -> trialDivision(publicKey.n, budget)
            FactorMethod.FERMAT -> fermat(publicKey.n, budget)
            FactorMethod.POLLARD_RHO -> pollardRho(publicKey.n, budget)
            FactorMethod.POLLARD_P_MINUS_1 -> pollardPMinus1(publicKey.n, budget)
        }
        val privateKey = (factorResult as? FactorResult.Found)?.let { found ->
            runCatching { recoverPrivateKey(publicKey, found.p, found.q) }.getOrNull()
        }
        return BreakOutcome(method, factorResult, privateKey)
    }

    /** Rebuilds d = e^-1 mod lambda(n) from the two factors. */
    fun recoverPrivateKey(publicKey: RsaPublicKey, p: BigInteger, q: BigInteger): RsaPrivateKey {
        require(p > BigInteger.ONE && q > BigInteger.ONE) { "p and q must both be greater than 1" }
        require(p * q == publicKey.n) {
            "p * q must equal n (got ${p * q}, expected ${publicKey.n})"
        }
        require(p != q) { "p and q must be distinct (n is a perfect square)" }
        val lambda = Rsa.lcm(p - BigInteger.ONE, q - BigInteger.ONE)
        val d = Rsa.modInverse(publicKey.e, lambda)
        return RsaPrivateKey(publicKey.n, d)
    }

    /**
     * Brute force: try every odd divisor up to [maxDivisor].
     * Only useful when n has a small factor.
     */
    fun trialDivision(n: BigInteger, maxDivisor: Long = 1_000_000L): FactorResult {
        val started = System.nanoTime()
        modulusProblem(n)?.let { return gaveUp(it, 0, started) }
        if (n.mod(TWO).signum() == 0) return found(TWO, n / TWO, 1, started)

        var attempts = 0L
        var divisor = 3L
        while (divisor <= maxDivisor) {
            val candidate = BigInteger.valueOf(divisor)
            if (candidate * candidate > n) {
                return gaveUp("no divisor below sqrt(n) within $maxDivisor", attempts, started)
            }
            attempts++
            if (n.mod(candidate).signum() == 0) {
                return found(candidate, n / candidate, attempts, started)
            }
            divisor += 2
        }
        return gaveUp("no divisor up to $maxDivisor", attempts, started)
    }

    /**
     * Fermat's method: writes n = a^2 - b^2 = (a-b)(a+b).
     * It converges in about (p+q)/2 - sqrt(n) steps, so it is fast only when
     * p and q are close together.
     */
    fun fermat(n: BigInteger, maxIterations: Long = 1_000_000L): FactorResult {
        val started = System.nanoTime()
        modulusProblem(n)?.let { return gaveUp(it, 0, started) }
        if (n.mod(TWO).signum() == 0) return found(TWO, n / TWO, 1, started)

        var a = n.sqrt()
        if (a * a < n) a += BigInteger.ONE
        var attempts = 0L
        while (attempts < maxIterations) {
            attempts++
            val bSquared = a * a - n
            val b = bSquared.sqrt()
            if (b * b == bSquared) {
                return found(a - b, a + b, attempts, started)
            }
            a += BigInteger.ONE
        }
        return gaveUp("no p ~= q pair after $maxIterations iterations", attempts, started)
    }

    /**
     * Pollard's rho with Floyd cycle detection. Finds a factor in roughly
     * sqrt(smallest factor) iterations, so ~2^16 steps for 32-bit factors.
     */
    fun pollardRho(
        n: BigInteger,
        maxIterations: Long = 1_000_000L,
        random: SecureRandom = SecureRandom(),
    ): FactorResult {
        val started = System.nanoTime()
        modulusProblem(n)?.let { return gaveUp(it, 0, started) }
        if (n.mod(TWO).signum() == 0) return found(TWO, n / TWO, 1, started)

        var totalSteps = 0L
        while (totalSteps < maxIterations) {
            // c = 1..n-1; the polynomial x^2 + c mod n must not be degenerate.
            val c = BigInteger(32, random).mod(n - BigInteger.ONE) + BigInteger.ONE
            val progress = rhoAttempt(n, c, maxIterations - totalSteps)
            totalSteps += progress.steps
            val factor = progress.factor
            if (factor != null) {
                return found(factor, n / factor, totalSteps, started)
            }
        }
        return gaveUp("no factor after $maxIterations rho steps", totalSteps, started)
    }

    /**
     * Pollard's p-1: works when p-1 is B-smooth, because every prime power
     * dividing p-1 is then at most [smoothnessBound].
     */
    fun pollardPMinus1(n: BigInteger, smoothnessBound: Long = 100_000L): FactorResult {
        val started = System.nanoTime()
        modulusProblem(n)?.let { return gaveUp(it, 0, started) }
        require(smoothnessBound in 2..MAX_SMOOTHNESS_BOUND) {
            "smoothness bound must be between 2 and $MAX_SMOOTHNESS_BOUND (got $smoothnessBound)"
        }
        if (n.mod(TWO).signum() == 0) return found(TWO, n / TWO, 1, started)

        val primes = primesUpTo(smoothnessBound)
        var attempts = 0L
        for (base in listOf(2L, 3L, 5L, 7L, 11L)) {
            var a = BigInteger.valueOf(base)
            for (prime in primes) {
                var power = prime
                while (power <= smoothnessBound / prime) power *= prime
                a = a.modPow(BigInteger.valueOf(power), n)
                attempts++
            }
            val g = (a - BigInteger.ONE).gcd(n)
            if (g > BigInteger.ONE && g < n) {
                return found(g, n / g, attempts, started)
            }
            // g == n means both p-1 and q-1 were smooth: retry with another base.
        }
        return gaveUp(
            "no factor with p-1 smooth below $smoothnessBound (probably a large prime factor in p-1)",
            attempts,
            started,
        )
    }

    /**
     * Encrypts every candidate in [from]..[to] with the public key and compares
     * with [ciphertext]. No factoring and no private key involved - this is why
     * small message spaces (PINs, short passwords) must never be RSA-encrypted raw.
     */
    fun bruteForceMessageRange(
        ciphertext: BigInteger,
        key: RsaPublicKey,
        from: Long,
        to: Long,
    ): BigInteger? {
        require(from >= 0) { "the search range must start at 0 or more (got $from)" }
        require(from <= to) { "the search range is empty: $from..$to" }
        var candidate = BigInteger.valueOf(from)
        val end = BigInteger.valueOf(to)
        while (candidate <= end && candidate < key.n) {
            if (Rsa.encrypt(candidate, key) == ciphertext) return candidate
            candidate += BigInteger.ONE
        }
        return null
    }

    /** Same as [bruteForceMessageRange] but with an explicit candidate list. */
    fun bruteForceMessage(
        ciphertext: BigInteger,
        key: RsaPublicKey,
        candidates: Iterable<BigInteger>,
    ): BigInteger? {
        for (candidate in candidates) {
            if (candidate.signum() >= 0 && candidate < key.n && Rsa.encrypt(candidate, key) == ciphertext) {
                return candidate
            }
        }
        return null
    }

    /**
     * Recovers m from c = m^e when there was no modular wrap (m^e < n),
     * by taking the exact integer e-th root. This is why RSA needs padding.
     * Returns null when c is not an exact e-th power.
     */
    fun integerRootAttack(ciphertext: BigInteger, e: BigInteger): BigInteger? {
        if (ciphertext.signum() < 0) return null
        if (e < TWO || e > BigInteger.valueOf(1000)) return null
        if (ciphertext < TWO) return ciphertext
        val root = integerRoot(ciphertext, e.toInt())
        return if (root.pow(e.toInt()) == ciphertext) root else null
    }

    /**
     * Common modulus attack: the same message m was encrypted with the same
     * modulus n under two coprime exponents e1 and e2. Bezout gives
     * a*e1 + b*e2 = 1, so m = c1^a * c2^b mod n - no factoring required,
     * which is why a modulus must never be shared between users.
     */
    fun commonModulusAttack(
        c1: BigInteger,
        e1: BigInteger,
        c2: BigInteger,
        e2: BigInteger,
        n: BigInteger,
    ): CommonModulusResult {
        if (n < BigInteger.valueOf(9)) {
            return CommonModulusResult.Failed("n is too small to be an RSA modulus (n = $n)")
        }
        if (e1 < TWO || e2 < TWO) {
            return CommonModulusResult.Failed("both exponents must be greater than 1")
        }
        if (c1.signum() < 0 || c1 >= n || c2.signum() < 0 || c2 >= n) {
            return CommonModulusResult.Failed("ciphertexts must satisfy 0 <= c < n")
        }

        val sharedWithFirst = c1.gcd(n)
        if (sharedWithFirst > BigInteger.ONE && sharedWithFirst < n) {
            return CommonModulusResult.FactorLeaked(sharedWithFirst)
        }
        val sharedWithSecond = c2.gcd(n)
        if (sharedWithSecond > BigInteger.ONE && sharedWithSecond < n) {
            return CommonModulusResult.FactorLeaked(sharedWithSecond)
        }

        val bezout = extendedGcd(e1, e2)
        if (bezout.divisor != BigInteger.ONE) {
            return CommonModulusResult.Failed("e1 and e2 are not coprime (gcd = ${bezout.divisor})")
        }

        val message = power(c1, bezout.x, n).multiply(power(c2, bezout.y, n)).mod(n)
        return CommonModulusResult.Recovered(message, bezout.x, bezout.y)
    }

    // --- internals -----------------------------------------------------------------

    /** Returns a reason when n cannot be an RSA modulus, null when it looks usable. */
    private fun modulusProblem(n: BigInteger): String? = when {
        n < BigInteger.valueOf(9) -> "n = $n is too small to be a semiprime"
        n.isProbablePrime(50) -> "n = $n is prime, so it is not an RSA modulus"
        else -> null
    }

    private fun found(
        first: BigInteger,
        second: BigInteger,
        attempts: Long,
        startedNanos: Long,
    ): FactorResult.Found {
        val p = minOf(first, second)
        val q = maxOf(first, second)
        return FactorResult.Found(p, q, attempts, elapsedMillis(startedNanos))
    }

    private fun gaveUp(reason: String, attempts: Long, startedNanos: Long): FactorResult.GaveUp =
        FactorResult.GaveUp(attempts, elapsedMillis(startedNanos), reason)

    private fun elapsedMillis(startedNanos: Long): Long = (System.nanoTime() - startedNanos) / 1_000_000

    private fun rhoAttempt(n: BigInteger, c: BigInteger, budget: Long): RhoProgress {
        var x = BigInteger.valueOf(2)
        var y = BigInteger.valueOf(2)
        var divisor = BigInteger.ONE
        var steps = 0L
        while (divisor == BigInteger.ONE && steps < budget) {
            x = (x * x + c).mod(n)
            y = (y * y + c).mod(n)
            y = (y * y + c).mod(n)
            divisor = (x - y).abs().gcd(n)
            steps++
        }
        return if (divisor == BigInteger.ONE || divisor == n) {
            RhoProgress(null, steps)
        } else {
            RhoProgress(divisor, steps)
        }
    }

    /** Integer part of the [exponent]-th root of [value], by Newton's method. */
    private fun integerRoot(value: BigInteger, exponent: Int): BigInteger {
        require(exponent >= 2) { "root exponent must be at least 2" }
        if (value < TWO) return value
        var x = BigInteger.ONE.shiftLeft((value.bitLength() + exponent - 1) / exponent)
        val n = BigInteger.valueOf(exponent.toLong())
        val nMinusOne = BigInteger.valueOf((exponent - 1).toLong())
        while (true) {
            val next = nMinusOne.multiply(x).add(value / x.pow(exponent - 1)).divide(n)
            if (next >= x) break
            x = next
        }
        while (x.pow(exponent) > value) x -= BigInteger.ONE
        while ((x + BigInteger.ONE).pow(exponent) <= value) x += BigInteger.ONE
        return x
    }

    private fun power(base: BigInteger, exponent: BigInteger, modulus: BigInteger): BigInteger =
        if (exponent.signum() >= 0) {
            base.modPow(exponent, modulus)
        } else {
            base.modInverse(modulus).modPow(exponent.negate(), modulus)
        }

    /** Returns the Bezout coefficients with a*x + b*y = gcd(a, b). */
    private fun extendedGcd(a: BigInteger, b: BigInteger): Bezout {
        var oldR = a
        var r = b
        var oldS = BigInteger.ONE
        var s = BigInteger.ZERO
        var oldT = BigInteger.ZERO
        var t = BigInteger.ONE
        while (r.signum() != 0) {
            val quotient = oldR / r
            val nextR = oldR - quotient * r
            oldR = r
            r = nextR
            val nextS = oldS - quotient * s
            oldS = s
            s = nextS
            val nextT = oldT - quotient * t
            oldT = t
            t = nextT
        }
        return Bezout(oldR, oldS, oldT)
    }

    private fun primesUpTo(bound: Long): List<Long> {
        val limit = bound.toInt()
        val sieve = BooleanArray(limit + 1) { true }
        sieve[0] = false
        if (limit >= 1) sieve[1] = false
        var i = 2
        while (i.toLong() * i <= limit) {
            if (sieve[i]) {
                var j = i * i
                while (j <= limit) {
                    sieve[j] = false
                    j += i
                }
            }
            i++
        }
        val primes = ArrayList<Long>()
        for (candidate in 2..limit) {
            if (sieve[candidate]) primes.add(candidate.toLong())
        }
        return primes
    }
}
