# Encrypted micro:bit radio link (AES-256-CBC)

Two BBC micro:bits talk over their built-in radio with every command encrypted. Button presses on the sender drive a pedestrian crossing, an alarm and a short victory tune on the receiver, using LEDs and a buzzer from the Kitronik Inventor's Kit. University IoT coursework from December 2025, written by Chukwuebuka David Harris, Jacob Eaton and Hemal Karmakar.

My part was the key derivation (SHA-256 and MD5 written from scratch in `encryption_utility.h`). The AES section is adapted from [tiny-AES-c](https://github.com/kokke/tiny-AES-c) (public domain).

## How it works

1. **Key exchange.** The sender makes a random 16-byte salt and a 16-byte IV and broadcasts them as one 32-byte packet.
2. **Key derivation.** Both boards derive a 32-byte key from the shared secret and the salt: `key = (SHA256(secret)[0:16] XOR MD5(salt)) || SHA256(secret)[16:32]`.
3. **Handshake.** The sender encrypts a random four-letter challenge. The receiver decrypts it and replies with the letters reversed. A correct reply means the receiver holds the same key.
4. **Commands.** Every command and confirmation is a 16-byte AES-256-CBC block. Each side moves its IV to the last ciphertext it sent or received, so the chain carries on from packet to packet.

| Input on sender | What the receiver does |
|---|---|
| Button A | Runs a full traffic-light cycle and tells the sender when it's red, then the sender counts down the crossing |
| Button B | Shows an alarm, flashes red, sends back a confirmation |
| A + B | Plays a short victory tune |

## Bug found when this was published

The submitted version's `ShiftRows` and `InvShiftRows` rotated bytes inside each **column** instead of across each **row**. tiny-AES stores the state column-major (`state[col * 4 + row]`), so the indexes have to step by 4. Because both boards ran the same wrong code, encryption and decryption still matched and the demo worked. The output just wasn't AES: it failed the NIST SP 800-38A test vectors. That's fixed here, and `tests/test_crypto.cpp` now checks the cipher against the full four-block NIST CBC-AES256 vector and checks SHA-256 and MD5 against their standard `"abc"` vectors.

The lesson I took from it: a round-trip test (encrypt, then decrypt, then compare) proves nothing about a cipher. Only known-answer tests do.

## Known weaknesses

This is a coursework demo, not something to trust. If I were reviewing it as an attacker:

- **No integrity check.** CBC with no MAC means ciphertext can be tampered with undetected. Worse, the receiver resets its IV to whatever 16-byte packet it last received, and the command strings are public. An attacker in radio range can record a command and replay it later by first sending one packet that sets the receiver's IV back to the value it had originally. An HMAC (or AES-GCM/CCM) plus a message counter would fix both.
- **Half the key never changes.** Bytes 16-31 of the key are just `SHA256(secret)`. The salt only affects the first 16 bytes.
- **Weak KDF.** A single hash of a short human-chosen secret, mixed with MD5 by XOR, is fast to brute-force. A proper KDF (HKDF, or PBKDF2 for a password) with a real random key would be the fix.
- **Predictable randomness.** Salt, IV and challenge come from `rand()` seeded once from the micro:bit RNG. They should come straight from the hardware RNG.
- **The handshake only proves one side.** The receiver proves it knows the key; the sender never does. The reply also goes back in plaintext.
- **Secrets on the serial port.** The sender prints the salt, IV and the first 8 bytes of the derived key over USB serial for debugging.
- **Hardcoded shared secret.** The secret is a constant compiled into both boards. It's a placeholder (`CHANGE_ME_SHARED_SECRET`) in this repo.

## Hardware

- 2 × BBC micro:bit
- Kitronik Inventor's Kit (LEDs, buzzer, resistors)
- Sender: red LED on P0, green LED on P1, buzzer on P2

## Build

Set the same `SECRET` in `sender.cpp` and `receiver.cpp`, then build each file as `main.cpp` in a [micro:bit CODAL](https://github.com/lancaster-university/microbit-v2-samples) project (one `.hex` per board) with `encryption_utility.h` alongside.

To run the crypto tests on a PC:

```bash
cd tests
g++ -std=c++11 -I.. test_crypto.cpp -o test_crypto && ./test_crypto
```

I haven't reflashed the boards since fixing `ShiftRows`. Both sides share the same header, so they should still agree with each other, and the host tests pass.

## Files

| File | Purpose |
|---|---|
| `sender.cpp` | Button handling, key exchange, challenge, sends commands |
| `receiver.cpp` | Decrypts commands, drives traffic lights, alarm and buzzer |
| `encryption_utility.h` | AES-256-CBC, SHA-256, MD5, key derivation |
| `tests/test_crypto.cpp` | Known-answer tests for the crypto |
