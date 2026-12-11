import java.math.BigInteger
import java.security.SecureRandom

/**
 * The public half of an RSA key: the modulus n = p * q and the public exponent e.
 */
data class RsaPublicKey(val n: BigInteger, val e: BigInteger)

/**
 * The private half of an RSA key: the modulus n and the private exponent d = e^-1 mod lambda(n).
 */
data class RsaPrivateKey(val n: BigInteger, val d: BigInteger)

/**
 * Everything produced by key generation. p, q and lambda(n) are kept so the
 * learning program can print the intermediate values.
 */
data class RsaKeyPair(
    val publicKey: RsaPublicKey,
    val privateKey: RsaPrivateKey,
    val p: BigInteger,
    val q: BigInteger,
    val lambda: BigInteger,
)

/**
 * A text message broken into numeric blocks, each of which fits in the modulus.
 * byteCount is kept because the last block is zero-padded during decryption.
 */
data class EncryptedText(val blocks: List<BigInteger>, val byteCount: Int)

/**
 * Textbook RSA (no padding), implemented with BigInteger so the same code works
 * for the 61/53 example and for keys of thousands of bits.
 *
 * WARNING: this is a teaching implementation. Real RSA needs OAEP padding and a
 * much larger modulus; encrypting raw numbers with it is not secure.
 */
object Rsa {

    val DEFAULT_EXPONENT: BigInteger = BigInteger.valueOf(65537)

    private const val MIN_PRIME_BITS = 3
    private val TWO = BigInteger.valueOf(2)

    /** Greatest common divisor of two numbers, always non-negative. */
    fun gcd(a: BigInteger, b: BigInteger): BigInteger {
        var x = a.abs()
        var y = b.abs()
        while (y.signum() != 0) {
            val remainder = x.mod(y)
            x = y
            y = remainder
        }
        return x
    }

    /** Least common multiple of two non-zero numbers. */
    fun lcm(a: BigInteger, b: BigInteger): BigInteger {
        require(a.signum() != 0 && b.signum() != 0) { "lcm is only defined for non-zero numbers" }
        return (a / gcd(a, b)).abs() * b.abs()
    }

    /**
     * Modular multiplicative inverse of [value] modulo [modulus], computed with the
     * extended Euclidean algorithm (kept explicit for learning purposes).
     * Throws IllegalArgumentException when the inverse does not exist.
     */
    fun modInverse(value: BigInteger, modulus: BigInteger): BigInteger {
        require(modulus > BigInteger.ONE) { "modulus must be greater than 1 (got $modulus)" }
        var oldR = modulus
        var r = value.mod(modulus)
        var oldS = BigInteger.ZERO
        var s = BigInteger.ONE
        while (r.signum() != 0) {
            val quotient = oldR / r
            val nextR = oldR - quotient * r
            oldR = r
            r = nextR
            val nextS = oldS - quotient * s
            oldS = s
            s = nextS
        }
        require(oldR == BigInteger.ONE) {
            "$value has no modular inverse modulo $modulus: gcd($value, $modulus) = $oldR"
        }
        return oldS.mod(modulus)
    }

    /**
     * Generates a random prime with exactly [bits] bits. The two highest bits are set,
     * so the product of two such primes also has close to 2 * [bits] bits.
     */
    fun generatePrime(bits: Int, random: SecureRandom = SecureRandom()): BigInteger {
        require(bits >= MIN_PRIME_BITS) {
            "an RSA prime needs at least $MIN_PRIME_BITS bits (got $bits)"
        }
        return BigInteger.probablePrime(bits, random)
    }

    /**
     * Picks a public exponent coprime with lambda(n). [preferred] (65537 by default)
     * is used when it satisfies 1 < e < lambda(n); otherwise the smallest valid
     * odd candidate is returned, which keeps tiny teaching keys usable.
     */
    fun chooseExponent(lambda: BigInteger, preferred: BigInteger = DEFAULT_EXPONENT): BigInteger {
        require(lambda > TWO) { "lambda(n) must be greater than 2 (got $lambda)" }
        if (preferred > BigInteger.ONE && preferred < lambda && gcd(preferred, lambda) == BigInteger.ONE) {
            return preferred
        }
        var candidate = BigInteger.valueOf(3)
        while (candidate < lambda) {
            if (gcd(candidate, lambda) == BigInteger.ONE) return candidate
            candidate += TWO
        }
        throw IllegalArgumentException("no valid public exponent found for lambda(n) = $lambda")
    }

    /**
     * Generates p, q, n = p*q, lambda(n) = lcm(p-1, q-1), e and d = e^-1 mod lambda(n).
     * [bitsPerPrime] is the size requested for each prime; n ends up with about twice that.
     */
    fun generateKeyPair(
        bitsPerPrime: Int,
        exponent: BigInteger = DEFAULT_EXPONENT,
        random: SecureRandom = SecureRandom(),
    ): RsaKeyPair {
        val p = generatePrime(bitsPerPrime, random)
        var q = generatePrime(bitsPerPrime, random)
        while (q == p) {
            q = generatePrime(bitsPerPrime, random)
        }
        val n = p * q
        val lambda = lcm(p - BigInteger.ONE, q - BigInteger.ONE)
        val e = chooseExponent(lambda, exponent)
        val d = modInverse(e, lambda)
        return RsaKeyPair(
            publicKey = RsaPublicKey(n, e),
            privateKey = RsaPrivateKey(n, d),
            p = p,
            q = q,
            lambda = lambda,
        )
    }

    /** c = m^e mod n. The message must satisfy 0 <= m < n. */
    fun encrypt(message: BigInteger, key: RsaPublicKey): BigInteger {
        require(key.n > BigInteger.ZERO) { "modulus n must be positive (got ${key.n})" }
        require(message.signum() >= 0 && message < key.n) {
            "message must satisfy 0 <= m < n (m = $message, n = ${key.n})"
        }
        return message.modPow(key.e, key.n)
    }

    /** m = c^d mod n. The ciphertext must satisfy 0 <= c < n. */
    fun decrypt(ciphertext: BigInteger, key: RsaPrivateKey): BigInteger {
        require(key.n > BigInteger.ZERO) { "modulus n must be positive (got ${key.n})" }
        require(ciphertext.signum() >= 0 && ciphertext < key.n) {
            "ciphertext must satisfy 0 <= c < n (c = $ciphertext, n = ${key.n})"
        }
        return ciphertext.modPow(key.d, key.n)
    }

    /** Encrypts UTF-8 text by splitting it into blocks smaller than n. */
    fun encryptText(text: String, key: RsaPublicKey): EncryptedText {
        val bytes = text.toByteArray(Charsets.UTF_8)
        require(bytes.isNotEmpty()) { "text to encrypt must not be empty" }
        val blockSize = blockSizeBytes(key.n)
        val blocks = bytes.toList().chunked(blockSize).map { chunk ->
            encrypt(BigInteger(1, chunk.toByteArray()), key)
        }
        return EncryptedText(blocks, bytes.size)
    }

    /** Reverses [encryptText], restoring the original UTF-8 text. */
    fun decryptText(ciphertext: EncryptedText, key: RsaPrivateKey): String {
        require(ciphertext.blocks.isNotEmpty()) { "ciphertext must not be empty" }
        require(ciphertext.byteCount > 0) { "byte count must be positive (got ${ciphertext.byteCount})" }
        val blockSize = blockSizeBytes(key.n)
        val blockCount = ciphertext.blocks.size
        val lastBlockLength = ciphertext.byteCount - (blockCount - 1) * blockSize
        require(lastBlockLength in 1..blockSize) {
            "byte count ${ciphertext.byteCount} does not match $blockCount block(s) of $blockSize byte(s)"
        }

        val plain = ByteArray(ciphertext.byteCount)
        var position = 0
        ciphertext.blocks.forEachIndexed { index, block ->
            val blockBytes = decrypt(block, key).toByteArray().let { bytes ->
                // BigInteger.toByteArray() prefixes a zero byte when the sign bit would be set.
                if (bytes.size == blockSize + 1 && bytes[0] == 0.toByte()) {
                    bytes.copyOfRange(1, bytes.size)
                } else {
                    bytes
                }
            }
            require(blockBytes.size <= blockSize) {
                "decrypted block $index needs ${blockBytes.size} bytes but only $blockSize fit in the modulus"
            }
            val length = if (index == blockCount - 1) lastBlockLength else blockSize
            // Each block is a fixed-width big-endian number, so missing high bytes are zeros.
            val startIndex = blockBytes.size - length
            if (startIndex >= 0) {
                blockBytes.copyInto(plain, destinationOffset = position, startIndex = startIndex, endIndex = blockBytes.size)
            } else {
                blockBytes.copyInto(plain, destinationOffset = position - startIndex, startIndex = 0, endIndex = blockBytes.size)
            }
            position += length
        }
        return plain.toString(Charsets.UTF_8)
    }

    /** Bytes per plaintext block: the largest k with 256^k <= n. */
    fun blockSizeBytes(n: BigInteger): Int {
        require(n > BigInteger.ZERO) { "modulus n must be positive (got $n)" }
        val blockSize = (n.bitLength() - 1) / 8
        require(blockSize >= 1) { "modulus n = $n is too small to encrypt text" }
        return blockSize
    }
}
