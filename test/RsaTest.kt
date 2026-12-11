import java.math.BigInteger
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class RsaTest {

    private fun big(value: Long): BigInteger = BigInteger.valueOf(value)

    @Test
    fun textbookExampleMatchesTheReferenceNumbers() {
        val p = big(61)
        val q = big(53)
        val e = big(17)

        assertEquals(big(4), Rsa.gcd(big(60), big(52)))
        assertEquals(big(780), Rsa.lcm(big(60), big(52)))

        val n = p * q
        assertEquals(big(3233), n)

        val lambda = Rsa.lcm(p - BigInteger.ONE, q - BigInteger.ONE)
        assertEquals(big(780), lambda)
        assertEquals(BigInteger.ONE, Rsa.gcd(e, lambda))

        val d = Rsa.modInverse(e, lambda)
        assertEquals(big(413), d)
        assertEquals(BigInteger.ONE, e * d % lambda)

        val ciphertext = Rsa.encrypt(big(65), RsaPublicKey(n, e))
        assertEquals(big(2790), ciphertext)
        assertEquals(big(65), Rsa.decrypt(ciphertext, RsaPrivateKey(n, d)))
    }

    @Test
    fun modInverseMatchesTheBigIntegerImplementation() {
        for (value in 2..60) {
            for (modulus in 3..120) {
                val a = big(value.toLong())
                val m = big(modulus.toLong())
                if (Rsa.gcd(a, m) == BigInteger.ONE) {
                    assertEquals(a.modInverse(m), Rsa.modInverse(a, m), "modInverse($a, $m)")
                } else {
                    assertFailsWith<IllegalArgumentException> { Rsa.modInverse(a, m) }
                }
            }
        }
    }

    @Test
    fun modInverseRejectsDegenerateModulus() {
        assertFailsWith<IllegalArgumentException> { Rsa.modInverse(big(3), BigInteger.ONE) }
        assertFailsWith<IllegalArgumentException> { Rsa.modInverse(big(3), BigInteger.ZERO) }
    }

    @Test
    fun generatedPrimesHaveTheRequestedBitLength() {
        val random = SecureRandom()
        for (bits in listOf(8, 32, 64)) {
            repeat(5) {
                val prime = Rsa.generatePrime(bits, random)
                assertEquals(bits, prime.bitLength(), "prime = $prime")
                assertTrue(prime.isProbablePrime(100), "$prime should be prime")
            }
        }
    }

    @Test
    fun generatePrimeRejectsTooFewBits() {
        assertFailsWith<IllegalArgumentException> { Rsa.generatePrime(1) }
        assertFailsWith<IllegalArgumentException> { Rsa.generatePrime(2) }
    }

    @Test
    fun generateKeyPairRejectsTooFewBits() {
        assertFailsWith<IllegalArgumentException> { Rsa.generateKeyPair(2) }
    }

    @Test
    fun chooseExponentPrefersTheDefaultWhenItFits() {
        // 255255 = 3 * 5 * 7 * 11 * 13 * 17, so 65537 is coprime with it.
        assertEquals(big(65537), Rsa.chooseExponent(big(255255)))
        // For a 6-bit key lambda(n) is much smaller than 65537, so the smallest valid odd exponent is used.
        assertEquals(big(7), Rsa.chooseExponent(big(780)))
    }

    @Test
    fun generatedKeyPairIsMathematicallyConsistent() {
        val keys = Rsa.generateKeyPair(32, random = SecureRandom())

        assertNotEquals(keys.p, keys.q, "p and q must be distinct primes")
        assertEquals(keys.p * keys.q, keys.publicKey.n)
        assertEquals(Rsa.lcm(keys.p - BigInteger.ONE, keys.q - BigInteger.ONE), keys.lambda)
        assertTrue(keys.publicKey.e > BigInteger.ONE && keys.publicKey.e < keys.lambda)
        assertEquals(BigInteger.ONE, Rsa.gcd(keys.publicKey.e, keys.lambda))
        assertEquals(BigInteger.ONE, keys.publicKey.e * keys.privateKey.d % keys.lambda)
        assertEquals(keys.publicKey.n, keys.privateKey.n)
    }

    @Test
    fun generatedKeyPairHonoursARequestedExponent() {
        // 6-bit primes are 53/59/61, so lambda(n) is one of 780, 1508 or 1740 -
        // none of them is divisible by 17, which makes e = 17 always usable.
        val keys = Rsa.generateKeyPair(6, exponent = big(17), random = SecureRandom())
        assertEquals(big(17), keys.publicKey.e)
        assertEquals(BigInteger.ONE, big(17) * keys.privateKey.d % keys.lambda)
    }

    @Test
    fun smallSixBitKeysStillRoundTrip() {
        val random = SecureRandom()
        repeat(10) {
            val keys = Rsa.generateKeyPair(6, random = random)
            val message = big(42)
            assertTrue(message < keys.publicKey.n)
            assertEquals(message, Rsa.decrypt(Rsa.encrypt(message, keys.publicKey), keys.privateKey))
        }
    }

    @Test
    fun numericRoundTripHandlesTheEdgesOfTheRange() {
        val keys = Rsa.generateKeyPair(64, random = SecureRandom())
        val n = keys.publicKey.n
        val messages = listOf(BigInteger.ZERO, BigInteger.ONE, big(42), n - BigInteger.ONE)
        for (message in messages) {
            val ciphertext = Rsa.encrypt(message, keys.publicKey)
            assertEquals(message, Rsa.decrypt(ciphertext, keys.privateKey), "message = $message")
        }
    }

    @Test
    fun encryptAndDecryptRejectValuesOutsideTheRange() {
        val n = big(3233)
        val publicKey = RsaPublicKey(n, big(17))
        val privateKey = RsaPrivateKey(n, big(413))
        assertFailsWith<IllegalArgumentException> { Rsa.encrypt(n, publicKey) }
        assertFailsWith<IllegalArgumentException> { Rsa.encrypt(big(-1), publicKey) }
        assertFailsWith<IllegalArgumentException> { Rsa.decrypt(n, privateKey) }
        assertFailsWith<IllegalArgumentException> { Rsa.decrypt(big(-1), privateKey) }
    }

    @Test
    fun textRoundTripHandlesUnicodeAndWhitespace() {
        val keys = Rsa.generateKeyPair(64, random = SecureRandom())
        val texts = listOf(
            "RSA",
            "Hello, RSA!",
            "clave publica con acentos: ñ, á, ü",
            "emoji test \uD83D\uDD10\uD83D\uDE00",
            "  leading and trailing spaces  ",
            "a".repeat(200),
        )
        for (text in texts) {
            val encrypted = Rsa.encryptText(text, keys.publicKey)
            assertEquals(text, Rsa.decryptText(encrypted, keys.privateKey), "text = \"$text\"")
        }
    }

    @Test
    fun textbookKeyCanEncryptTextOneBytePerBlock() {
        val keys = RsaKeyPair(
            publicKey = RsaPublicKey(big(3233), big(17)),
            privateKey = RsaPrivateKey(big(3233), big(413)),
            p = big(61),
            q = big(53),
            lambda = big(780),
        )
        assertEquals(1, Rsa.blockSizeBytes(keys.publicKey.n))
        val encrypted = Rsa.encryptText("RSA", keys.publicKey)
        assertEquals(3, encrypted.blocks.size)
        assertEquals("RSA", Rsa.decryptText(encrypted, keys.privateKey))
    }

    @Test
    fun textHelpersRejectEmptyInput() {
        val keys = Rsa.generateKeyPair(64, random = SecureRandom())
        assertFailsWith<IllegalArgumentException> { Rsa.encryptText("", keys.publicKey) }
        assertFailsWith<IllegalArgumentException> {
            Rsa.decryptText(EncryptedText(emptyList(), 0), keys.privateKey)
        }
    }
}
