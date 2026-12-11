import java.math.BigInteger
import java.security.SecureRandom

private var currentKeys: RsaKeyPair? = null

fun main() {
    println("=== RSA learning playground (textbook RSA, no padding) ===")
    println("RSA without padding is for learning only - never protect real data with it.")
    println()
    while (true) {
        printMenu()
        when (askLine("Choose an option: ") ?: return) {
            "0" -> {
                println("Bye!")
                return
            }
            "1" -> runTextbookExample()
            "2" -> currentKeys = generateKeysInteractively() ?: return
            "3" -> {
                val keys = currentKeys
                if (keys == null) {
                    println("Generate keys first (option 2).")
                } else {
                    if (!encryptDecryptInteractively(keys)) return
                }
            }
            "4" -> {
                val keys = currentKeys
                if (keys == null) println("No keys yet - generate them with option 2.") else printKeys(keys)
            }
            "5" -> if (!attackInteractively()) return
            else -> println("Unknown option, try again.")
        }
        println()
    }
}

private fun printMenu() {
    println("1) Run the textbook example (p=61, q=53, e=17, m=65)")
    println("2) Generate keys for a chosen prime bit-length")
    println("3) Encrypt / decrypt with the current keys")
    println("4) Show current keys")
    println("5) Attack RSA (recover the private key or the plaintext)")
    println("0) Quit")
}

/**
 * Walks through the reference example step by step and checks every value.
 */
private fun runTextbookExample() {
    println()
    println("--- Textbook example: p = 61, q = 53, e = 17, m = 65 ---")
    val one = BigInteger.ONE
    val p = BigInteger.valueOf(61)
    val q = BigInteger.valueOf(53)
    val n = p * q
    val pMinusOne = p - one
    val qMinusOne = q - one
    val lambda = Rsa.lcm(pMinusOne, qMinusOne)
    val e = BigInteger.valueOf(17)
    val d = Rsa.modInverse(e, lambda)
    val message = BigInteger.valueOf(65)
    val ciphertext = Rsa.encrypt(message, RsaPublicKey(n, e))
    val decrypted = Rsa.decrypt(ciphertext, RsaPrivateKey(n, d))

    println("n = p * q                  = $p * $q = $n")
    println("lambda(n) = lcm(p-1, q-1)  = lcm($pMinusOne, $qMinusOne) = $lambda")
    println("gcd(e, lambda(n))          = gcd($e, $lambda) = ${Rsa.gcd(e, lambda)}")
    println("d = e^-1 mod lambda(n)     = $d")
    println("check (e * d) mod lambda   = ${(e * d).mod(lambda)}")
    println("public key  (n, e)         = ($n, $e)")
    println("private key (n, d)         = ($n, $d)")
    println("c = m^e mod n              = 65^17 mod $n = $ciphertext")
    println("m = c^d mod n              = $ciphertext^$d mod $n = $decrypted")

    val matches = n == BigInteger.valueOf(3233) &&
        lambda == BigInteger.valueOf(780) &&
        d == BigInteger.valueOf(413) &&
        ciphertext == BigInteger.valueOf(2790) &&
        decrypted == message
    println(if (matches) "OK: every value matches the textbook example" else "ERROR: a value differs from the textbook example")
}

/**
 * Asks for the size of the two primes and builds a fresh key pair.
 */
private fun generateKeysInteractively(): RsaKeyPair? {
    println()
    println("Two random primes are generated; n = p*q ends up with about twice the requested bits.")
    println("Try 6 for something close to the 61/53 example, 512 for a 1024-bit key, more to see big numbers.")
    val bits = askInt("Bits per prime", 512) ?: return null
    if (bits < 16) {
        println("Note: $bits-bit primes keep the arithmetic readable, but such a key is trivially breakable.")
    }
    if (bits > 2048) {
        println("Generating ${bits}-bit primes can take a while.")
    }
    val exponentAnswer = askLine("Public exponent e (blank for the default ${Rsa.DEFAULT_EXPONENT}): ") ?: return null
    val requestedExponent = if (exponentAnswer.isEmpty()) {
        Rsa.DEFAULT_EXPONENT
    } else {
        exponentAnswer.toBigIntegerOrNull() ?: run {
            println("\"$exponentAnswer\" is not a whole number, using the default ${Rsa.DEFAULT_EXPONENT}.")
            Rsa.DEFAULT_EXPONENT
        }
    }

    println("Generating primes...")
    val started = System.nanoTime()
    val keys = Rsa.generateKeyPair(bits, requestedExponent, SecureRandom())
    val elapsedMillis = (System.nanoTime() - started) / 1_000_000
    printKeys(keys)
    if (keys.publicKey.e != requestedExponent) {
        println("Note: e = $requestedExponent cannot be used with this lambda(n); picked e = ${keys.publicKey.e} instead.")
    }
    println("Key generation took $elapsedMillis ms.")
    return keys
}

private fun printKeys(keys: RsaKeyPair) {
    println()
    println("p         = ${keys.p}")
    println("q         = ${keys.q}")
    println("n = p * q = ${keys.publicKey.n}   (${keys.publicKey.n.bitLength()} bits)")
    println("lambda(n) = lcm(p-1, q-1) = ${keys.lambda}")
    println("e         = ${keys.publicKey.e}")
    println("d         = e^-1 mod lambda(n) = ${keys.privateKey.d}")
    println("public key  (n, e) = (${keys.publicKey.n}, ${keys.publicKey.e})")
    println("private key (n, d) = (${keys.privateKey.n}, ${keys.privateKey.d})")
}

/**
 * Returns false when the input stream ended, so main can quit cleanly.
 */
private fun encryptDecryptInteractively(keys: RsaKeyPair): Boolean {
    println()
    println("Modulus n = ${keys.publicKey.n} (${keys.publicKey.n.bitLength()} bits)")
    println("1) number  2) text")
    val kind = askLine("Message kind [1]: ")?.ifEmpty { "1" } ?: return false
    return when (kind) {
        "2" -> encryptTextInteractively(keys)
        else -> encryptNumberInteractively(keys)
    }
}

private fun encryptNumberInteractively(keys: RsaKeyPair): Boolean {
    val n = keys.publicKey.n
    while (true) {
        val input = askLine("Number to encrypt (0 <= m < n, blank to cancel): ") ?: return false
        if (input.isEmpty()) return true
        val message = input.toBigIntegerOrNull()
        if (message == null) {
            println("Please enter a whole number.")
            continue
        }
        if (message.signum() < 0 || message >= n) {
            println("The message must satisfy 0 <= m < $n, otherwise modular exponentiation cannot round-trip it.")
            continue
        }
        val ciphertext = Rsa.encrypt(message, keys.publicKey)
        val decrypted = Rsa.decrypt(ciphertext, keys.privateKey)
        println("c = m^e mod n = $message^${keys.publicKey.e} mod $n = $ciphertext")
        println("m = c^d mod n = $ciphertext^${keys.privateKey.d} mod $n = $decrypted")
        println(if (decrypted == message) "OK: round-trip recovered the original message" else "ERROR: round-trip failed")
        return true
    }
}

private fun encryptTextInteractively(keys: RsaKeyPair): Boolean {
    val text = askLine("Text to encrypt (UTF-8): ") ?: return false
    if (text.isEmpty()) {
        println("Nothing to encrypt.")
        return true
    }
    val encrypted = Rsa.encryptText(text, keys.publicKey)
    val decrypted = Rsa.decryptText(encrypted, keys.privateKey)
    println("plaintext  = \"$text\" (${encrypted.byteCount} UTF-8 bytes)")
    println("block size = ${Rsa.blockSizeBytes(keys.publicKey.n)} byte(s) per block, ${encrypted.blocks.size} block(s)")
    println("ciphertext = ${encrypted.blocks}")
    println("decrypted  = \"$decrypted\"")
    println(if (decrypted == text) "OK: round-trip recovered the original text" else "ERROR: round-trip failed")
    return true
}

private fun askLine(prompt: String): String? {
    print(prompt)
    System.out.flush()
    return readlnOrNull()?.trim()
}

private fun askInt(prompt: String, default: Int): Int? {
    while (true) {
        val answer = askLine("$prompt [$default]: ") ?: return null
        if (answer.isEmpty()) return default
        val value = answer.toIntOrNull()
        if (value != null && value > 0) return value
        println("Please enter a positive whole number.")
    }
}

private fun attackInteractively(): Boolean {
    println()
    println("--- RSA attacks (they use only the public key, like a real attacker) ---")
    println("1) Trial division (brute force small primes)")
    println("2) Fermat factorization (primes close together)")
    println("3) Pollard's rho (general purpose)")
    println("4) Pollard's p-1 (smooth p-1)")
    println("5) Brute-force the message (no factoring)")
    println("6) Low-exponent integer root")
    println("7) Common modulus attack (two ciphertexts, same n)")
    println("8) Challenge: generate a fresh key and try to break it")
    println("0) Back")
    return when (askLine("Choose an attack: ") ?: return false) {
        "0" -> true
        "1" -> factorAttackInteractively(FactorMethod.TRIAL_DIVISION)
        "2" -> factorAttackInteractively(FactorMethod.FERMAT)
        "3" -> factorAttackInteractively(FactorMethod.POLLARD_RHO)
        "4" -> factorAttackInteractively(FactorMethod.POLLARD_P_MINUS_1)
        "5" -> bruteForceMessageInteractively()
        "6" -> integerRootInteractively()
        "7" -> commonModulusInteractively()
        "8" -> challengeInteractively()
        else -> {
            println("Unknown option, try again.")
            true
        }
    }
}

private fun factorAttackInteractively(method: FactorMethod): Boolean {
    val publicKey = resolvePublicKey() ?: return false
    val budgetDefault = when (method) {
        FactorMethod.TRIAL_DIVISION -> 1_000_000L
        FactorMethod.FERMAT -> 1_000_000L
        FactorMethod.POLLARD_RHO -> 1_000_000L
        FactorMethod.POLLARD_P_MINUS_1 -> 100_000L
    }
    val budgetPrompt = when (method) {
        FactorMethod.TRIAL_DIVISION -> "Largest divisor to test"
        FactorMethod.FERMAT -> "Maximum iterations"
        FactorMethod.POLLARD_RHO -> "Maximum rho steps"
        FactorMethod.POLLARD_P_MINUS_1 -> "Smoothness bound"
    }
    val budget = askLong(budgetPrompt, budgetDefault) ?: return false

    println("Attacking n = ${publicKey.n} (${publicKey.n.bitLength()} bits) with ${method.displayName}...")
    val outcome = RsaAttack.breakKey(publicKey, method, budget)
    when (val result = outcome.factorResult) {
        is FactorResult.Found -> {
            println("FACTORED after ${result.attempts} steps and ${result.elapsedMillis} ms")
            println("p = ${result.p}")
            println("q = ${result.q}")
            val privateKey = outcome.privateKey
            if (privateKey == null) {
                println("The modulus was factored, but e = ${publicKey.e} has no inverse modulo lambda(n).")
            } else {
                println("d = ${privateKey.d}")
                crossCheck(result, publicKey)
                println("Anyone holding these factors now has the private key.")
                if (!decryptWithRecoveredKey(privateKey)) return false
            }
        }
        is FactorResult.GaveUp -> {
            println("GAVE UP after ${result.attempts} steps and ${result.elapsedMillis} ms")
            println("Reason: ${result.reason}")
            println("This is exactly why real RSA keys use 2048 bits or more.")
        }
    }
    return true
}

private fun resolvePublicKey(): RsaPublicKey? {
    val current = currentKeys?.publicKey
    while (true) {
        val answer = askLine(
            if (current == null) "Modulus n: " else "Modulus n (blank for the current key): ",
        ) ?: return null
        if (answer.isEmpty() && current != null) return current
        val n = answer.toBigIntegerOrNull()
        if (n == null || n < BigInteger.valueOf(9)) {
            println("Enter the modulus as a whole number of at least 9.")
            continue
        }
        val eAnswer = askLine("Public exponent e (blank for ${Rsa.DEFAULT_EXPONENT}): ") ?: return null
        val e = if (eAnswer.isEmpty()) Rsa.DEFAULT_EXPONENT else eAnswer.toBigIntegerOrNull()
        if (e == null || e < BigInteger.valueOf(2) || e >= n) {
            println("Enter an exponent with 1 < e < n.")
            continue
        }
        return RsaPublicKey(n, e)
    }
}

private fun bruteForceMessageInteractively(): Boolean {
    val publicKey = resolvePublicKey() ?: return false
    val ciphertext = askCiphertext(publicKey, "Ciphertext c: ") ?: return false
    val from = askLong("Search candidates from", 0L, minimum = 0L) ?: return false
    val to = askLong("Search candidates to", 1_000L) ?: return false
    if (from > to) {
        println("The range $from..$to is empty.")
        return true
    }

    println("Encrypting every candidate in $from..$to with the public key...")
    val started = System.nanoTime()
    val message = RsaAttack.bruteForceMessageRange(ciphertext, publicKey, from, to)
    val elapsedMillis = (System.nanoTime() - started) / 1_000_000
    if (message == null) {
        println("Not found in $from..$to after $elapsedMillis ms.")
        println("A large or padded message space defeats this attack.")
    } else {
        println("Recovered m = $message after $elapsedMillis ms - no factoring needed.")
        println("Small message spaces (PINs, short passwords) must never be encrypted raw.")
    }
    return true
}

private fun integerRootInteractively(): Boolean {
    val ciphertextAnswer = askLine("Ciphertext c (the value m^e, before the modulus is applied): ") ?: return false
    val ciphertext = ciphertextAnswer.toBigIntegerOrNull()
    if (ciphertext == null || ciphertext.signum() < 0) {
        println("Enter a non-negative whole number.")
        return true
    }
    val e = askExponent("Public exponent e", BigInteger.valueOf(3)) ?: return false

    val message = RsaAttack.integerRootAttack(ciphertext, e)
    if (message == null) {
        println("c is not an exact ${e}-th power, so the plaintext was wrapped by the modulus.")
        println("That is what padding (or a large enough message) buys you.")
    } else {
        println("Recovered m = $message because m^e = c < n: the modulus never came into play.")
    }
    return true
}

private fun commonModulusInteractively(): Boolean {
    println()
    println("Provide two ciphertexts of the same message under the same n but different exponents.")
    val publicKey = resolvePublicKey() ?: return false
    val e1 = askExponent("First public exponent e1", BigInteger.valueOf(17)) ?: return false
    val c1 = askCiphertext(publicKey, "First ciphertext c1: ") ?: return false
    val e2 = askExponent("Second public exponent e2", BigInteger.valueOf(65537)) ?: return false
    if (e2 == e1) {
        println("The exponents must differ for this attack.")
        return true
    }
    val c2 = askCiphertext(publicKey, "Second ciphertext c2: ") ?: return false

    when (val result = RsaAttack.commonModulusAttack(c1, e1, c2, e2, publicKey.n)) {
        is CommonModulusResult.Recovered -> {
            println("Recovered m = ${result.message} without factoring n.")
            println("Because ${result.bezoutA} * $e1 + ${result.bezoutB} * $e2 = 1, so m = c1^a * c2^b mod n.")
        }
        is CommonModulusResult.FactorLeaked -> {
            println("gcd(c, n) = ${result.factor}: the ciphertext itself shares a factor with n.")
            println("p = ${result.factor}, q = ${publicKey.n / result.factor}, so the private key follows.")
        }
        is CommonModulusResult.Failed -> println("Attack failed: ${result.reason}")
    }
    return true
}

private fun challengeInteractively(): Boolean {
    val bits = askInt("Bits per prime for the challenge key", 16) ?: return false
    val budget = askLong("Budget per attack", 1_000_000L) ?: return false

    println("Generating a fresh key with $bits-bit primes...")
    val keys = Rsa.generateKeyPair(bits)
    println("n = ${keys.publicKey.n} (${keys.publicKey.n.bitLength()} bits), e = ${keys.publicKey.e}")
    println()
    for (method in FactorMethod.entries) {
        val outcome = RsaAttack.breakKey(keys.publicKey, method, budget)
        val result = outcome.factorResult
        val status = if (result is FactorResult.Found) "BROKEN" else "gave up"
        println("${method.displayName}: $status after ${result.attempts} steps / ${result.elapsedMillis} ms")
    }
    println()
    println("Tiny keys fall in milliseconds while the general methods give up as n grows.")
    println("That gap is the whole security margin of RSA - real keys use 2048+ bits.")
    return true
}

private fun crossCheck(factored: FactorResult.Found, attacked: RsaPublicKey) {
    val known = currentKeys ?: return
    if (known.publicKey.n != attacked.n) return
    val matches = (known.p == factored.p && known.q == factored.q) ||
        (known.p == factored.q && known.q == factored.p)
    println(
        if (matches) {
            "Cross-check: the recovered p and q match the app's stored key."
        } else {
            "Cross-check: the recovered factors differ from the app's stored key."
        },
    )
}

private fun decryptWithRecoveredKey(privateKey: RsaPrivateKey): Boolean {
    val answer = askLine("Ciphertext to decrypt with the recovered key (blank to skip): ") ?: return false
    if (answer.isEmpty()) return true
    val ciphertext = answer.toBigIntegerOrNull()
    if (ciphertext == null || ciphertext.signum() < 0 || ciphertext >= privateKey.n) {
        println("That is not a ciphertext with 0 <= c < n.")
        return true
    }
    val message = Rsa.decrypt(ciphertext, privateKey)
    println("m = c^d mod n = $message")
    printAsTextIfPrintable(message)
    return true
}

private fun printAsTextIfPrintable(message: BigInteger) {
    if (message.signum() == 0) return
    val bytes = message.toByteArray().let { raw ->
        if (raw.size > 1 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
    }
    val text = bytes.toString(Charsets.UTF_8)
    if (text.isNotEmpty() && text.all { it.code in 32..126 }) {
        println("As printable text: \"$text\"")
    }
}

private fun askCiphertext(key: RsaPublicKey, prompt: String): BigInteger? {
    while (true) {
        val answer = askLine(prompt) ?: return null
        val value = answer.toBigIntegerOrNull()
        if (value == null || value.signum() < 0 || value >= key.n) {
            println("Enter a whole number with 0 <= c < n (n = ${key.n}).")
            continue
        }
        return value
    }
}

private fun askLong(prompt: String, default: Long, minimum: Long = 1L): Long? {
    while (true) {
        val answer = askLine("$prompt [$default]: ") ?: return null
        if (answer.isEmpty()) return default
        val value = answer.toLongOrNull()
        if (value != null && value >= minimum) return value
        println("Please enter a whole number of at least $minimum.")
    }
}

private fun askExponent(prompt: String, default: BigInteger): BigInteger? {
    while (true) {
        val answer = askLine("$prompt [$default]: ") ?: return null
        if (answer.isEmpty()) return default
        val value = answer.toBigIntegerOrNull()
        if (value != null && value >= BigInteger.valueOf(2)) return value
        println("Please enter a whole number greater than 1.")
    }
}

