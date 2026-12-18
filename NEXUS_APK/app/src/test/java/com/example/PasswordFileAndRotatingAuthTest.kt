package com.example

import android.content.Context
import android.net.Uri
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DynamicRotationState
import com.example.crypto.InMemorySecretVault
import com.example.crypto.PasswordFileManager
import com.example.crypto.PasswordFileMatchStatus
import com.example.crypto.PasswordFileParseResult
import com.example.crypto.RotatingAuthEngine
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.data.prefs.AuthenticationMode
import com.example.network.RelayWebSocketClient
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class PasswordFileAndRotatingAuthTest {

    @Test
    fun `valid pass txt parses cleanly, strips BOM, ignores comments and blank lines, trims entries, and preserves exact order`() {
        val raw = "\uFEFF# REMOTE296 pass.txt\r\n\r\n  Alpha-1111  \r\nBravo-2222\r\n# inline comment\r\nCharlie-3333\r\n"
            .toByteArray(StandardCharsets.UTF_8)
        val parsed = PasswordFileManager.parseAndValidate(raw)
        assertTrue(parsed is PasswordFileParseResult.Valid)
        val valid = parsed as PasswordFileParseResult.Valid
        assertEquals(listOf("Alpha-1111", "Bravo-2222", "Charlie-3333"), valid.entries)
        assertEquals("Alpha-1111\nBravo-2222\nCharlie-3333", valid.canonicalContent)

        val manager = PasswordFileManager()
        val meta = manager.loadFromBytes(raw, "pass.txt").getOrThrow()
        assertTrue(meta.isLoaded)
        assertEquals(3, meta.entryCount)
        assertEquals(PasswordFileMatchStatus.LOADED_UNVERIFIED, meta.matchStatus)
        assertEquals("Alpha-1111", String(manager.getEntryCopyAtPosition(1)!!))
        assertEquals("Bravo-2222", String(manager.getEntryCopyAtPosition(2)!!))
        assertEquals("Charlie-3333", String(manager.getEntryCopyAtPosition(3)!!))
    }

    @Test
    fun `arbitrary extensions are accepted for valid UTF-8 files while malformed UTF-8, empty file, short entry, control chars, duplicates, and oversized file are rejected`() {
        val manager = PasswordFileManager()

        // Arbitrary extensions & extensionless filenames are accepted when valid UTF-8 credential lines
        assertTrue(manager.loadFromBytes("Alpha-1111\nBravo-2222".toByteArray(), "vault_keys.json").isSuccess)
        assertTrue(manager.loadFromBytes("Alpha-1111\nBravo-2222".toByteArray(), "nexus_creds").isSuccess)
        assertTrue(manager.loadFromBytes("Alpha-1111\nBravo-2222".toByteArray(), "custom.key").isSuccess)

        // Empty file & comment/whitespace-only file
        assertTrue(PasswordFileManager.parseAndValidate(ByteArray(0)) is PasswordFileParseResult.Invalid)
        assertTrue(PasswordFileManager.parseAndValidate("# comment only\n   \n  \r\n".toByteArray()) is PasswordFileParseResult.Invalid)

        // Malformed UTF-8 bytes
        val badUtf8 = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x80.toByte())
        assertTrue(PasswordFileManager.parseAndValidate(badUtf8) is PasswordFileParseResult.Invalid)

        // Entry shorter than 8 chars
        val tooShort = "Alpha-1111\nshort77".toByteArray(StandardCharsets.UTF_8)
        assertTrue(PasswordFileManager.parseAndValidate(tooShort) is PasswordFileParseResult.Invalid)

        // Control characters
        val controlChar = "Alpha-1111\nBravo\u0007-2222".toByteArray(StandardCharsets.UTF_8)
        assertTrue(PasswordFileManager.parseAndValidate(controlChar) is PasswordFileParseResult.Invalid)

        // Duplicate entry
        val dupEntries = "Alpha-1111\nBravo-2222\nAlpha-1111".toByteArray(StandardCharsets.UTF_8)
        val dupResult = PasswordFileManager.parseAndValidate(dupEntries)
        assertTrue(dupResult is PasswordFileParseResult.Invalid)
        assertTrue((dupResult as PasswordFileParseResult.Invalid).reason.contains("Duplicate"))

        // Oversized file (> 256 KB)
        val oversized = ByteArray(ProtocolConfig.PASSFILE_MAX_BYTES + 10) { 'A'.code.toByte() }
        assertTrue(PasswordFileManager.parseAndValidate(oversized) is PasswordFileParseResult.Invalid)
    }

    @Test
    fun `canonical SHA-256 fingerprint matches identical CRLF vs LF files and detects order change or modification`() {
        val androidMgr = PasswordFileManager()
        val pcMgr = PasswordFileManager()

        val sharedContent = "Pass-One-296\nPass-Two-296\nPass-Three-296\n".toByteArray(StandardCharsets.UTF_8)
        val pcContentCrLf = "Pass-One-296\r\nPass-Two-296\r\nPass-Three-296\r\n".toByteArray(StandardCharsets.UTF_8)
        val reorderedContent = "Pass-Two-296\nPass-One-296\nPass-Three-296\n".toByteArray(StandardCharsets.UTF_8)
        val modifiedContent = "Pass-One-296\nPass-Two-296\nPass-MODIFIED\n".toByteArray(StandardCharsets.UTF_8)

        androidMgr.loadFromBytes(sharedContent, "pass.txt").getOrThrow()
        pcMgr.loadFromBytes(pcContentCrLf, "pass.txt").getOrThrow()
        assertEquals(androidMgr.computeCanonicalSha256Hex(), pcMgr.computeCanonicalSha256Hex())

        val reorderedMgr = PasswordFileManager()
        reorderedMgr.loadFromBytes(reorderedContent, "pass.txt").getOrThrow()
        assertNotEquals(androidMgr.computeCanonicalSha256Hex(), reorderedMgr.computeCanonicalSha256Hex())

        val modifiedMgr = PasswordFileManager()
        modifiedMgr.loadFromBytes(modifiedContent, "pass.txt").getOrThrow()
        assertNotEquals(androidMgr.computeCanonicalSha256Hex(), modifiedMgr.computeCanonicalSha256Hex())
    }

    @Test
    fun `unreadable or revoked URI clears previous loaded secrets without silent fallback`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val manager = PasswordFileManager()

        val loaded = manager.loadFromBytes("Secret-1111\nSecret-2222".toByteArray(), "pass.txt")
        assertTrue(loaded.isSuccess)
        assertTrue(manager.hasLoadedEntries())

        val revokedUri = Uri.parse("content://com.example.missing.provider/document/pass.txt")
        val failed = manager.loadFromUri(context.contentResolver, revokedUri, takePersistablePermission = false)
        assertTrue(failed.isFailure)
        assertFalse(manager.hasLoadedEntries())
        assertEquals(0, manager.entryCount())
        assertNull(manager.getEntryCopy(0))
    }

    @Test
    fun `rotating auth engine builds deterministic v2 proofs and commits confirmed advancements with deduplication`() {
        val manager = PasswordFileManager()
        val entries = (1..50).joinToString("\n") { "RotPass-Entry-%03d".format(it) }
        manager.loadFromBytes(entries.toByteArray(StandardCharsets.UTF_8), "pass.txt").getOrThrow()
        val engine = RotatingAuthEngine(manager)

        val initial = DynamicRotationState.initial(50)
        assertEquals(2, initial.position)

        val p1 = engine.buildV2RotatingProof(initial, "apk-1", "req-1", "nonce-1").getOrThrow()
        assertEquals(64, p1.proofHex.length)
        assertEquals(2, p1.position1Based)

        val (nextState, applied1) = engine.commitConfirmedDynamicRotation("pair:req-1", initial)
        assertTrue(applied1)
        assertEquals(11, nextState.position)

        // Duplicate confirmation ID MUST NOT advance twice
        val (dupState, applied2) = engine.commitConfirmedDynamicRotation("pair:req-1", nextState)
        assertFalse(applied2)
        assertEquals(11, dupState.position)

        val p2 = engine.buildV2RotatingProof(nextState, "apk-1", "sess-1", "srv-nonce-1").getOrThrow()
        assertEquals(11, p2.position1Based)
        assertNotEquals(p1.proofHex, p2.proofHex)
    }

    @Test
    fun `secret vault stores and clears retained credentials and pairing authorization events parse cleanly`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val relayClient = RelayWebSocketClient(context, scope)
        val prefsHandle = createIsolatedTestPreferences("passfile_rot")
        val prefs = prefsHandle.prefs
        val repo = Remote296Repository(prefs, db, relayClient, vault, identityMgr, scope = scope)

        val secretBytes = "ManualVaultSecret296".toByteArray(StandardCharsets.UTF_8)
        vault.putSecret("retained_test", secretBytes)
        assertArrayEquals(secretBytes, vault.getSecret("retained_test"))
        vault.deleteSecret("retained_test")
        assertNull(vault.getSecret("retained_test"))

        repo.setAuthenticationMode(AuthenticationMode.ROTATING_PASSWORD_FILE)
        assertEquals(AuthenticationMode.ROTATING_PASSWORD_FILE, prefs.settingsFlow.first().authMode)
        assertEquals(AuthStatus.UNAUTHENTICATED, repo.securityState.value.authStatus)

        repo.setAuthenticationMode(AuthenticationMode.MANUAL_PASSWORD)
        assertEquals(AuthenticationMode.MANUAL_PASSWORD, prefs.settingsFlow.first().authMode)

        val authEvt = ProtocolCodec.parseIncoming(
            """{"type":"first_connection_pairing_authorized","request_id":"req_1","apk_id":"apk_1","pc_device_id":"pc_1","pc_public_key":"gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=","status":"authorized"}"""
        ) as IncomingRelayEvent.FirstConnectionPairingAuthorized
        assertEquals("pc_1", authEvt.pcDeviceId)
        assertEquals("authorized", authEvt.status)

        val rejEvt = ProtocolCodec.parseIncoming(
            """{"type":"first_connection_pairing_rejected","request_id":"req_1","apk_id":"apk_1","pc_device_id":"pc_1","reason":"invalid_rotating_credential"}"""
        ) as IncomingRelayEvent.FirstConnectionPairingRejected
        assertEquals("invalid_rotating_credential", rejEvt.reason)

        relayClient.shutdown()
        prefsHandle.close()
        db.close()
        scope.cancel()
    }
}
