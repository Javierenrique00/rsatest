import java.math.BigInteger
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RsaAttackTest {

    private fun big(value: Long): BigInteger = BigInteger.valueOf(value)

    @Test
    fun trialDivisionRecoversTheTextbookExample() {
        val n = big(3233)
        val found = assertIs<FactorResult.Found>(RsaAttack.trialDivision(n, 10_000))
        assertEquals(big(53), found.p)
        assertEquals(big(61), found.q)

        val publicKey = RsaPublicKey(n, big(17))
        val privateKey = RsaAttack.recoverPrivateKey(publicKey, found.p, found.q)
        assertEquals(big(413), privateKey.d)
        assertEquals(big(65), Rsa.decrypt(big(2790), privateKey))
    }

    @Test
    fun trialDivisionRejectsAPrimeModulus() {
        val result = assertIs<FactorResult.GaveUp>(RsaAttack.trialDivision(big(104729), 10_000))
        assertTrue(result.reason.contains("prime"), "unexpected reason: ${result.reason}")
        assertEquals(0L, result.attempts)
    }

    @Test
    fun fermatFactorsClosePrimesQuickly() {
        // |p - q| = 12, so Fermat converges after a handful of iterations.
        val n = big(99991) * big(100003)
        val found = assertIs<FactorResult.Found>(RsaAttack.fermat(n, 10_000))
        assertEquals(big(99991), found.p)
        assertEquals(big(100003), found.q)
        assertTrue(found.attempts < 10, "Fermat should need very few steps, took ${found.attempts}")
    }

    @Test
    fun pollardRhoFactorsA64BitSemiprime() {
        // Both factors are prime, so the expected work is about sqrt(1e9) rho steps.
        val n = big(1000000007) * big(1000000009)
        val found = assertIs<FactorResult.Found>(RsaAttack.pollardRho(n, 2_000_000))
        assertEquals(n, found.p * found.q)
        assertEquals(big(1000000007), found.p)
        assertEquals(big(1000000009), found.q)
    }

    @Test
    fun pollardPMinus1FactorsASmoothPrimeMinusOne() {
        // 65537 - 1 = 2^16 is smooth; 1000000007 - 1 = 2 * 500000003 is not.
        val n = big(65537) * big(1000000007)
        val found = assertIs<FactorResult.Found>(RsaAttack.pollardPMinus1(n, 100_000))
        assertEquals(big(65537), found.p)
        assertEquals(big(1000000007), found.q)
    }

    @Test
    fun pollardRhoGivesUpQuicklyOnA128BitSemiprime() {
        val keys = Rsa.generateKeyPair(64, random = SecureRandom())
        val started = System.nanoTime()
        val result = assertIs<FactorResult.GaveUp>(RsaAttack.pollardRho(keys.publicKey.n, 20_000))
        val elapsedMillis = (System.nanoTime() - started) / 1_000_000
        assertTrue(result.attempts <= 20_000)
        assertTrue(elapsedMillis < 5_000, "giving up must be fast, took $elapsedMillis ms")
    }

    @Test
    fun recoveredPrivateKeyDecryptsWhatThePublicKeyEncrypted() {
        val keys = Rsa.generateKeyPair(32, random = SecureRandom())
        val recovered = RsaAttack.recoverPrivateKey(keys.publicKey, keys.p, keys.q)
        assertEquals(keys.privateKey.d, recovered.d)

        val ciphertext = Rsa.encrypt(big(12345), keys.publicKey)
        assertEquals(big(12345), Rsa.decrypt(ciphertext, recovered))
    }

    @Test
    fun recoverPrivateKeyRejectsMismatchedFactors() {
        val publicKey = RsaPublicKey(big(3233), big(17))
        assertFailsWith<IllegalArgumentException> { RsaAttack.recoverPrivateKey(publicKey, big(53), big(59)) }
    }

    @Test
    fun breakKeyRecoversATinyGeneratedKeyEndToEnd() {
        val keys = Rsa.generateKeyPair(6, random = SecureRandom())
        val outcome = RsaAttack.breakKey(keys.publicKey, FactorMethod.TRIAL_DIVISION, 10_000)
        assertIs<FactorResult.Found>(outcome.factorResult)
        val recovered = assertNotNull(outcome.privateKey)
        val ciphertext = Rsa.encrypt(big(7), keys.publicKey)
        assertEquals(big(7), Rsa.decrypt(ciphertext, recovered))
    }

    @Test
    fun bruteForceFindsTheMessageWithoutAnyFactoring() {
        val publicKey = RsaPublicKey(big(3233), big(17))
        val ciphertext = Rsa.encrypt(big(65), publicKey)

        assertEquals(big(65), RsaAttack.bruteForceMessageRange(ciphertext, publicKey, 0, 100))
        assertNull(RsaAttack.bruteForceMessageRange(ciphertext, publicKey, 0, 60))
        assertEquals(big(65), RsaAttack.bruteForceMessage(ciphertext, publicKey, listOf(big(1), big(65), big(99))))
        assertNull(RsaAttack.bruteForceMessage(ciphertext, publicKey, listOf(big(1), big(2), big(3))))
    }

    @Test
    fun integerRootRecoversAnUnwrappedMessage() {
        val message = big(12345)
        val ciphertext = message.pow(3)

        assertEquals(message, RsaAttack.integerRootAttack(ciphertext, big(3)))
        assertNull(RsaAttack.integerRootAttack(ciphertext + BigInteger.ONE, big(3)))
        assertEquals(big(0), RsaAttack.integerRootAttack(big(0), big(3)))
        assertEquals(big(1), RsaAttack.integerRootAttack(big(1), big(3)))
        assertNull(RsaAttack.integerRootAttack(ciphertext, big(1)))
    }

    @Test
    fun commonModulusRecoversTheMessageWithoutFactoring() {
        val n = big(3233)
        val e1 = big(17)
        val e2 = big(7)
        val message = big(65)
        val c1 = Rsa.encrypt(message, RsaPublicKey(n, e1))
        val c2 = Rsa.encrypt(message, RsaPublicKey(n, e2))

        val recovered = assertIs<CommonModulusResult.Recovered>(
            RsaAttack.commonModulusAttack(c1, e1, c2, e2, n),
        )
        assertEquals(message, recovered.message)
        assertEquals(BigInteger.ONE, recovered.bezoutA * e1 + recovered.bezoutB * e2)
    }

    @Test
    fun commonModulusLeaksAFactorWhenTheCiphertextSharesOne() {
        val n = big(3233)
        val leaked = assertIs<CommonModulusResult.FactorLeaked>(
            RsaAttack.commonModulusAttack(big(53), big(17), big(17), big(7), n),
        )
        assertEquals(big(53), leaked.factor)
    }

    @Test
    fun commonModulusFailsForNonCoprimeExponents() {
        val n = big(3233)
        val c1 = Rsa.encrypt(big(65), RsaPublicKey(n, big(6)))
        val c2 = Rsa.encrypt(big(65), RsaPublicKey(n, big(10)))
        val failed = assertIs<CommonModulusResult.Failed>(
            RsaAttack.commonModulusAttack(c1, big(6), c2, big(10), n),
        )
        assertTrue(failed.reason.contains("coprime"), "unexpected reason: ${failed.reason}")
    }
}
