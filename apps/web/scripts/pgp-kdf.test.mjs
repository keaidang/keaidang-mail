import test from "node:test"
import assert from "node:assert/strict"
import * as openpgp from "openpgp"

const ARGON2_CONFIG = {
  aeadProtect: true,
  s2kType: openpgp.enums.s2k.argon2,
  s2kArgon2Params: {
    passes: 3,
    parallelism: 4,
    memoryExponent: 16,
  },
}

test("Argon2id key generation requires aeadProtect and roundtrips cleanly", async () => {
  const pass = "Test-Passphrase-123!"
  const pair = await openpgp.generateKey({
    type: "ecc",
    curve: "curve25519Legacy",
    userIDs: [{ name: "Alice", email: "alice@example.test" }],
    passphrase: pass,
    format: "armored",
    config: ARGON2_CONFIG,
  })
  const priv = await openpgp.readPrivateKey({ armoredKey: pair.privateKey })
  assert.equal(priv.keyPacket.s2k?.type, "argon2")
  assert.equal(priv.keyPacket.s2kUsage, 253)

  const unlocked = await openpgp.decryptKey({ privateKey: priv, passphrase: pass })
  assert.equal(unlocked.isDecrypted(), true)

  await assert.rejects(() =>
    openpgp.decryptKey({ privateKey: priv, passphrase: "Wrong-Passphrase-999!" })
  )
})

test("Legacy iterated v4 key re-encrypts to Argon2id + AEAD preserving fingerprint", async () => {
  const oldPass = "Old-Passphrase-111!"
  const newPass = "New-Passphrase-222!"
  const legacy = await openpgp.generateKey({
    type: "ecc",
    curve: "curve25519Legacy",
    userIDs: [{ name: "Bob", email: "bob@example.test" }],
    passphrase: oldPass,
    format: "armored",
    config: {
      aeadProtect: false,
      s2kType: openpgp.enums.s2k.iterated,
      s2kIterationCountByte: 224,
    },
  })
  const legacyPriv = await openpgp.readPrivateKey({ armoredKey: legacy.privateKey })
  const originalFp = legacyPriv.getFingerprint().toUpperCase()
  assert.equal(legacyPriv.keyPacket.s2k?.type, "iterated")

  const decrypted = await openpgp.decryptKey({ privateKey: legacyPriv, passphrase: oldPass })
  const upgraded = await openpgp.encryptKey({
    privateKey: decrypted,
    passphrase: newPass,
    config: ARGON2_CONFIG,
  })
  const reparsed = await openpgp.readPrivateKey({ armoredKey: upgraded.armor() })
  assert.equal(reparsed.getFingerprint().toUpperCase(), originalFp)
  assert.equal(reparsed.keyPacket.s2k?.type, "argon2")
  assert.equal(reparsed.keyPacket.s2kUsage, 253)

  const unlockedAgain = await openpgp.decryptKey({ privateKey: reparsed, passphrase: newPass })
  assert.equal(unlockedAgain.isDecrypted(), true)
})
