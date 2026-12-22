# RSA Learning Playground

A console application that implements **textbook RSA from scratch** in Kotlin and then
**breaks it** with the classic cryptanalytic attacks. Every intermediate value is
printed, so you can follow the arithmetic instead of trusting a black box.

> **Educational use only.** This is textbook RSA with no padding. It exists to show
> *why* real RSA needs OAEP padding and 2048-bit keys. Never protect real data with it.

## Video walkthrough

Watch the 6-bit RSA attack explainer video: [rsa-6bit-attack.mp4](rsa-attack-video/rsa-6bit-attack.mp4)

## Quick start

You need nothing preinstalled — no JDK, no build tool. The `kotlin` wrapper script
downloads the Kotlin Toolchain (and a JDK) on first use, then caches it.

```bash
git clone <this-repo-url>
cd rsatest
./kotlin run
```

On Windows use `.\kotlin.bat run` instead.

| Command           | What it does                                    |
| ----------------- | ----------------------------------------------- |
| `./kotlin run`    | Compile and start the interactive menu          |
| `./kotlin test`   | Compile and run the 29 unit tests               |
| `./kotlin build`  | Compile everything without running anything     |
| `./kotlin clean`  | Delete `build/` and the local caches            |

## Example session

Choosing option `1` walks through the reference example from the RSA literature and
verifies every single value:

```text
=== RSA learning playground (textbook RSA, no padding) ===
RSA without padding is for learning only - never protect real data with it.

1) Run the textbook example (p=61, q=53, e=17, m=65)
2) Generate keys for a chosen prime bit-length
3) Encrypt / decrypt with the current keys
4) Show current keys
5) Attack RSA (recover the private key or the plaintext)
0) Quit
Choose an option: 1

--- Textbook example: p = 61, q = 53, e = 17, m = 65 ---
n = p * q                  = 61 * 53 = 3233
lambda(n) = lcm(p-1, q-1)  = lcm(60, 52) = 780
gcd(e, lambda(n))          = gcd(17, 780) = 1
d = e^-1 mod lambda(n)     = 413
check (e * d) mod lambda   = 1
public key  (n, e)         = (3233, 17)
private key (n, d)         = (3233, 413)
c = m^e mod n              = 65^17 mod 3233 = 2790
m = c^d mod n              = 2790^413 mod 3233 = 65
OK: every value matches the textbook example
```

## The maths in the code

```text
n    = p * q                 modulus, published as part of the key
λ(n) = lcm(p - 1, q - 1)     Carmichael function (smaller than φ(n), same result)
e                          public exponent, chosen so gcd(e, λ(n)) = 1
d    = e⁻¹ mod λ(n)          private exponent, via the extended Euclidean algorithm
c    = mᵉ mod n              encryption
m    = cᵈ mod n              decryption
```

`Rsa.kt` implements all of this with `BigInteger`, so the same code handles the
4-digit textbook key and a 4096-bit one. Text messages are split into fixed-width
blocks of *k* bytes, where *k* is the largest integer with `256^k ≤ n`; the original
byte count is kept so the zero padding on the last block can be stripped.

## The attacks

`RsaAttack.kt` takes only the **public** key, exactly like a real attacker. Every
factoring method is budgeted, so it either finds a factor or gives up cleanly — big
keys demonstrate their security instead of hanging the program.

| # | Attack                     | What it needs            | It works when                                  |
| - | -------------------------- | ------------------------ | ---------------------------------------------- |
| 1 | Trial division             | `n`                      | `n` has a small factor                         |
| 2 | Fermat factorization       | `n`                      | `p` and `q` are close together                 |
| 3 | Pollard's rho              | `n`                      | the smallest factor is roughly ≤ 2³²           |
| 4 | Pollard's p−1              | `n`                      | `p−1` is smooth                                |
| 5 | Message brute force        | `n`, `e`, `c`, a range   | the message space is tiny (PINs, passwords)    |
| 6 | Low-exponent integer root  | `n`, `e`, `c`            | `mᵉ < n`, so the modulus never wrapped         |
| 7 | Common modulus             | `n`, `e₁`, `e₂`, `c₁`, `c₂` | one message is encrypted with two coprime exponents under the same `n` |

Mode **8** generates a fresh key and runs all four factoring methods against it with
a shared budget, which is the clearest way to see the security margin: tiny keys fall
in milliseconds, and the general methods give up as `n` grows.

Attacks 5–7 recover the plaintext **without factoring anything**, which is the whole
argument for padding and for never reusing a modulus.

## Project layout

```text
.
├─ src/
│  ├─ main.kt          interactive menu, input validation, printed walkthroughs
│  ├─ Rsa.kt           textbook RSA: gcd, lcm, modInverse, key generation, text blocks
│  └─ RsaAttack.kt     factoring methods + the three no-factoring attacks
├─ test/
│  ├─ RsaTest.kt       15 tests: reference numbers, round-trips, edge cases
│  └─ RsaAttackTest.kt 14 tests: every attack, including the cases where it must fail
├─ module.yaml         Kotlin Toolchain module definition (`product: jvm/app`)
├─ kotlin / kotlin.bat wrapper scripts — these must stay in the repository
├─ .github/workflows/build.yml
├─ .gitignore  .gitattributes  .editorconfig
├─ LICENSE  NOTICE
└─ README.md
```

`build/` and `.idea/` are generated locally and are deliberately ignored: they are not
needed to compile or test the project.

## Tests

```bash
./kotlin test
```

29 tests cover the textbook values (`n = 3233`, `λ(n) = 780`, `d = 413`, `c = 2790`),
numeric and UTF-8 round-trips (including emoji and accented characters), the range
checks that must throw, and each attack — both the case where it succeeds and the case
where it must give up. `modInverse` is cross-checked against `BigInteger.modInverse`
for every coprime pair up to 60 × 120.

## Contributing

Bug reports and pull requests are welcome. Keep the code dependency-free (JDK plus
`kotlin.test` only) and add a test for every attack or primitive you touch.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for
attribution.
