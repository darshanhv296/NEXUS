package com.example

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.mutablePreferencesOf
import androidx.datastore.preferences.core.stringPreferencesKey
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DynamicRotationPattern
import com.example.crypto.DynamicRotationState
import com.example.crypto.PasswordFileManager
import com.example.crypto.RotatingAuthEngine
import com.example.crypto.toLowerHex
import com.example.data.Phase1AuthStateCoordinator
import com.example.data.prefs.AppPreferencesRepository
import com.example.data.prefs.PersistedPcRotationState
import com.example.protocol.AuthDiagnosticsLogger
import com.example.protocol.ProtocolConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.runBlocking
import org.bouncycastle.util.encoders.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets

/**
 * Offline pure-JVM verification suite for REMOTE296 v2.0 Phase 1 (B1 + B2).
 *
 * Runs with standard JUnit 4 (no Robolectric or network dependency) against real
 * Jetpack PreferenceDataStore files and the production [Phase1AuthStateCoordinator],
 * [AppPreferencesRepository], [PasswordFileManager], [RotatingAuthEngine], and [AuthCryptoEngine].
 */
class Phase1HydrationAndPerPcRotationTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // Exact Section 17 Dummy Test Inputs (REMOTE296_V2_ANDROID_PROTOCOL_CONTRACT.md)
    private val apkId = "apk_demo_001"
    private val apkEd25519Seed = ByteArray(32) { 0x01 }
    private val expectedApkPubB64 = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="

    private val pcId = "pc_demo_001"
    private val pcEd25519Seed = ByteArray(32) { 0x02 }
    private val expectedPcPubB64 = "gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q="

    private val pcX25519Priv = ByteArray(32) { 0x11 }
    private val expectedPcX25519PubB64 = "e06Qm75//kTEZaIgA31gjuNYl9Me+XLwf3SJLLD3PxM="

    private val clientX25519Priv = ByteArray(32) { 0x22 }
    private val expectedClientX25519PubB64 = "D6poTtKIZ7l/Smot7l34zpdOdrcBjj8iocTPJnhXDyA="

    private val sessionId = "sess_demo_001"
    private val serverNonce = "srv_nonce_001"
    private val clientNonce = "cli_nonce_001"
    private val dummyRotatingCred = "DUMMY-CRED-0002"
    private val dummyManualPassword = "DummyManualPass99!"

    private fun buildPassFileBytes(entryCount: Int = 54, prefix: String = "DUMMY-CRED"): ByteArray {
        val lines = (1..entryCount).joinToString("\n") { i ->
            "$prefix-%04d".format(i)
        }
        return lines.toByteArray(StandardCharsets.UTF_8)
    }

    private fun newDataStore(file: File, scope: CoroutineScope): DataStore<Preferences> =
        PreferenceDataStoreFactory.create(
            scope = scope,
            produceFile = { file }
        )

    private class DelayedDataStore(
        private val delegate: DataStore<Preferences>,
        private val gate: CompletableDeferred<Unit>
    ) : DataStore<Preferences> {
        override val data: Flow<Preferences> = delegate.data.onEach { gate.await() }
        override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences =
            delegate.updateData(transform)
    }

    private class NeverEmittingDataStore : DataStore<Preferences> {
        override val data: Flow<Preferences> = flow { CompletableDeferred<Unit>().await() }
        override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences {
            throw UnsupportedOperationException("Not expected in timeout test")
        }
    }

    private class FailingDataStore(private val error: Throwable) : DataStore<Preferences> {
        override val data: Flow<Preferences> = flow { throw error }
        override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences {
            throw error
        }
    }

    @Test
    fun `B1 delayed DataStore hydration blocks auth decisions until persisted settings load`() = runBlocking {
        val dsFile = File(tempFolder.newFolder("b1_delay"), "phase1.preferences_pb")

        // Seed persisted state on disk as a previously paired/registered installation
        val seedScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val seedPrefs = AppPreferencesRepository(newDataStore(dsFile, seedScope))
        seedPrefs.setHasRegisteredWithRelay(true)
        seedPrefs.pinPcPublicKey("pc_demo_001", expectedPcPubB64)
        seedScope.cancel()
        delay(50)

        // Restart with a gated DataStore to simulate slow disk hydration before auth_challenge
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val gate = CompletableDeferred<Unit>()
        val delayedDs = DelayedDataStore(newDataStore(dsFile, dsScope), gate)
        val prefs = AppPreferencesRepository(delayedDs)
        val pfm = PasswordFileManager()
        val coordinator = Phase1AuthStateCoordinator(
            prefs = prefs,
            passwordFileManager = pfm,
            rotatingAuthEngine = RotatingAuthEngine(pfm),
            scope = appScope,
            hydrationTimeoutMs = 3_000L
        )
        coordinator.startHydration()

        val hydratedDeferred = async { coordinator.awaitHydratedSettings() }
        delay(120)
        // Must still be waiting — never falls back to default AppSettings(hasRegisteredWithRelay=false)
        assertFalse("Hydration barrier must block until DataStore emits", hydratedDeferred.isCompleted)

        // Release DataStore emission
        gate.complete(Unit)
        val settings = hydratedDeferred.await().getOrThrow()

        assertTrue("Registered installation must choose register_apk, not temporary discovery", coordinator.shouldRegisterWithRelay(settings))
        assertEquals(expectedPcPubB64, coordinator.resolveTrustedPinnedPcKey("pc_demo_001", settings))
        assertNull("Unpinned PC must never resolve a trusted key", coordinator.resolveTrustedPinnedPcKey("pc_unpinned", settings))

        appScope.cancel()
        dsScope.cancel()
    }

    @Test
    fun `B1 hydration timeout and DataStore failure both fail closed`() = runBlocking {
        // Case 1: Hydration timeout
        val timeoutScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val pfm1 = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(), "pass.txt") }
        val timeoutCoord = Phase1AuthStateCoordinator(
            prefs = AppPreferencesRepository(NeverEmittingDataStore()),
            passwordFileManager = pfm1,
            rotatingAuthEngine = RotatingAuthEngine(pfm1),
            scope = timeoutScope,
            hydrationTimeoutMs = 150L
        )
        timeoutCoord.startHydration()

        val timeoutRes = timeoutCoord.awaitHydratedSettings()
        assertTrue("Timeout must fail closed", timeoutRes.isFailure)
        val timeoutProof = timeoutCoord.buildRotatingProofForPc("pc_demo_001", apkId, "req_1", "nonce_1")
        assertTrue("Rotating proof must fail closed on hydration timeout", timeoutProof.isFailure)
        val (_, advancedOnTimeout) = timeoutCoord.commitConfirmedRotationForPc(
            pcId = "pc_demo_001",
            confirmationId = "pair:pc_demo_001:req_1",
            stateUsed = DynamicRotationState(2, 0)
        )
        assertFalse("Commit must fail closed on hydration timeout", advancedOnTimeout)
        timeoutScope.cancel()

        // Case 2: DataStore IO failure
        val failScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val pfm2 = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(), "pass.txt") }
        val failCoord = Phase1AuthStateCoordinator(
            prefs = AppPreferencesRepository(FailingDataStore(IOException("Corrupted DataStore"))),
            passwordFileManager = pfm2,
            rotatingAuthEngine = RotatingAuthEngine(pfm2),
            scope = failScope,
            hydrationTimeoutMs = 1_000L
        )
        failCoord.startHydration()

        val failRes = failCoord.awaitHydratedSettings()
        assertTrue("IO error must fail closed", failRes.isFailure)
        val failProof = failCoord.buildRotatingProofForPc("pc_demo_001", apkId, "req_2", "nonce_2")
        assertTrue("Rotating proof must fail closed on DataStore error", failProof.isFailure)
        failScope.cancel()
    }

    @Test
    fun `B2 two PCs retain independent Dynamic 2-9-6 rotation positions across app restart`() = runBlocking {
        val dsFile = File(tempFolder.newFolder("b2_multi_pc"), "phase1_multi.preferences_pb")
        val passBytes = buildPassFileBytes(54)

        // --- App Session 1 ---
        val appScope1 = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScope1 = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefs1 = AppPreferencesRepository(newDataStore(dsFile, dsScope1))
        val pfm1 = PasswordFileManager().apply { loadFromBytes(passBytes, "pass.txt").getOrThrow() }
        val coord1 = Phase1AuthStateCoordinator(
            prefs = prefs1,
            passwordFileManager = pfm1,
            rotatingAuthEngine = RotatingAuthEngine(pfm1),
            scope = appScope1
        )
        coord1.startHydration()
        coord1.awaitHydratedSettings().getOrThrow()

        // PC 1: pairing at pos=2 -> confirmed -> advances to pos=11 (jumpIndex=1)
        val pc1PairProof = coord1.buildRotatingProofForPc("pc_demo_001", apkId, "req_pair_001", "nonce_pair_1234").getOrThrow()
        assertEquals(DynamicRotationState(2, 0), pc1PairProof.stateUsed)
        assertEquals("d1d07ce1c4211119987e42e61eae0322c924642c6b3ed4c2afa6b105ea86d52f", pc1PairProof.proofHex)
        val (pc1AfterPair, pc1PairAdv) = coord1.commitConfirmedRotationForPc("pc_demo_001", "pair:pc_demo_001:req_pair_001", pc1PairProof.stateUsed)
        assertTrue(pc1PairAdv)
        assertEquals(DynamicRotationState(11, 1), pc1AfterPair)

        // PC 1: handshake at pos=11 -> confirmed -> advances to pos=17 (jumpIndex=2)
        val pc1HsProof = coord1.buildRotatingProofForPc("pc_demo_001", apkId, "sess_1", "srv_1").getOrThrow()
        assertEquals(DynamicRotationState(11, 1), pc1HsProof.stateUsed)
        val (pc1AfterHs, pc1HsAdv) = coord1.commitConfirmedRotationForPc("pc_demo_001", "hs:pc_demo_001:sess_1", pc1HsProof.stateUsed)
        assertTrue(pc1HsAdv)
        assertEquals(DynamicRotationState(17, 2), pc1AfterHs)

        // PC 2: completely independent -> still starts at pos=2 -> pairing advances PC 2 only to pos=11 (jumpIndex=1)
        val pc2PairProof = coord1.buildRotatingProofForPc("pc_demo_002", apkId, "req_pair_pc2", "nonce_pc2").getOrThrow()
        assertEquals(DynamicRotationState(2, 0), pc2PairProof.stateUsed)
        val (pc2AfterPair, pc2PairAdv) = coord1.commitConfirmedRotationForPc("pc_demo_002", "pair:pc_demo_002:req_pair_pc2", pc2PairProof.stateUsed)
        assertTrue(pc2PairAdv)
        assertEquals(DynamicRotationState(11, 1), pc2AfterPair)
        // Verify PC 1 was unaffected by PC 2
        assertEquals(DynamicRotationState(17, 2), coord1.resolveRotationStateForPc("pc_demo_001").getOrThrow())

        // Shut down Session 1 completely (simulate app process termination)
        appScope1.cancel()
        dsScope1.cancel()
        delay(50)

        // --- App Session 2 (fresh instances on same DataStore file) ---
        val appScope2 = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScope2 = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefs2 = AppPreferencesRepository(newDataStore(dsFile, dsScope2))
        val pfm2 = PasswordFileManager().apply { loadFromBytes(passBytes, "pass.txt").getOrThrow() }
        val coord2 = Phase1AuthStateCoordinator(
            prefs = prefs2,
            passwordFileManager = pfm2,
            rotatingAuthEngine = RotatingAuthEngine(pfm2),
            scope = appScope2
        )
        coord2.startHydration()
        val restoredSettings = coord2.awaitHydratedSettings().getOrThrow()

        assertEquals(PersistedPcRotationState(17, 2), restoredSettings.rotationStateByPc["pc_demo_001"])
        assertEquals(PersistedPcRotationState(11, 1), restoredSettings.rotationStateByPc["pc_demo_002"])

        // Verify next proofs use exact per-PC positions after restart
        val pc1PostRestart = coord2.buildRotatingProofForPc("pc_demo_001", apkId, "sess_2", "srv_2").getOrThrow()
        assertEquals(DynamicRotationState(17, 2), pc1PostRestart.stateUsed)
        val expectedPc1Proof = AuthCryptoEngine.computeDynamic296ProofHex("DUMMY-CRED-0017".toCharArray(), apkId, "sess_2", "srv_2")
        assertEquals(expectedPc1Proof, pc1PostRestart.proofHex)

        val pc2PostRestart = coord2.buildRotatingProofForPc("pc_demo_002", apkId, "sess_3", "srv_3").getOrThrow()
        assertEquals(DynamicRotationState(11, 1), pc2PostRestart.stateUsed)
        val expectedPc2Proof = AuthCryptoEngine.computeDynamic296ProofHex("DUMMY-CRED-0011".toCharArray(), apkId, "sess_3", "srv_3")
        assertEquals(expectedPc2Proof, pc2PostRestart.proofHex)

        // Advance PC 1 across the [9, 6, 2] cycle wrap (+2 -> 19, jumpIndex=0); PC 2 stays at (11, 1)
        val (pc1Next, pc1NextAdv) = coord2.commitConfirmedRotationForPc("pc_demo_001", "hs:pc_demo_001:sess_2", pc1PostRestart.stateUsed)
        assertTrue(pc1NextAdv)
        assertEquals(DynamicRotationState(19, 0), pc1Next)
        assertEquals(DynamicRotationState(11, 1), coord2.resolveRotationStateForPc("pc_demo_002").getOrThrow())

        appScope2.cancel()
        dsScope2.cancel()
    }

    @Test
    fun `B2 pass file replacement and removal never reset persisted per-PC rotation state`() = runBlocking {
        val dsFile = File(tempFolder.newFolder("b2_pass_replace"), "phase1_replace.preferences_pb")
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefs = AppPreferencesRepository(newDataStore(dsFile, dsScope))
        val pfm = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54, "FIRST-FILE"), "pass.txt").getOrThrow() }
        val coord = Phase1AuthStateCoordinator(
            prefs = prefs,
            passwordFileManager = pfm,
            rotatingAuthEngine = RotatingAuthEngine(pfm),
            scope = appScope
        )
        coord.startHydration()
        coord.awaitHydratedSettings().getOrThrow()

        // Advance PC 1 to (17, 2) and PC 2 to (11, 1)
        coord.commitConfirmedRotationForPc("pc_demo_001", "pair:pc1:1", DynamicRotationState(2, 0))
        coord.commitConfirmedRotationForPc("pc_demo_001", "hs:pc1:1", DynamicRotationState(11, 1))
        coord.commitConfirmedRotationForPc("pc_demo_002", "pair:pc2:1", DynamicRotationState(2, 0))

        // Replace pass.txt with a new file (same behavior as handleImportedCredentialsResult)
        pfm.loadFromBytes(buildPassFileBytes(54, "SECOND-FILE"), "pass_new.txt").getOrThrow()
        prefs.setPassFileReference("content://docs/pass_new.txt", "pass_new.txt")
        prefs.setVerifiedCredentialsFingerprint(pfm.computeCanonicalSha256Hex())
        prefs.setLastCredentialsVerifiedMs(null)
        coord.syncWithCurrentEntryCount()

        // Persisted positions MUST remain untouched (never reset to 2)
        assertEquals(DynamicRotationState(17, 2), coord.resolveRotationStateForPc("pc_demo_001").getOrThrow())
        assertEquals(DynamicRotationState(11, 1), coord.resolveRotationStateForPc("pc_demo_002").getOrThrow())
        val replacedProof = coord.buildRotatingProofForPc("pc_demo_001", apkId, "sess_r", "nonce_r").getOrThrow()
        assertEquals(
            AuthCryptoEngine.computeDynamic296ProofHex("SECOND-FILE-0017".toCharArray(), apkId, "sess_r", "nonce_r"),
            replacedProof.proofHex
        )

        // Remove pass.txt (same behavior as clearSelectedPasswordFile)
        pfm.clearLoadedSecrets()
        prefs.setPassFileReference(null, null)
        prefs.setVerifiedCredentialsFingerprint(null)
        prefs.setLastCredentialsVerifiedMs(null)
        delay(50)

        // DataStore MUST still retain per-PC rotation positions after pass.txt removal
        val afterRemoval = prefs.settingsFlow.first()
        assertEquals(PersistedPcRotationState(17, 2), afterRemoval.rotationStateByPc["pc_demo_001"])
        assertEquals(PersistedPcRotationState(11, 1), afterRemoval.rotationStateByPc["pc_demo_002"])

        // Re-import a 50-entry pass.txt -> positions still preserved!
        pfm.loadFromBytes(buildPassFileBytes(50, "THIRD-FILE"), "pass_reimport.txt").getOrThrow()
        coord.syncWithCurrentEntryCount()
        assertEquals(DynamicRotationState(17, 2), coord.resolveRotationStateForPc("pc_demo_001").getOrThrow())
        assertEquals(DynamicRotationState(11, 1), coord.resolveRotationStateForPc("pc_demo_002").getOrThrow())

        appScope.cancel()
        dsScope.cancel()
    }

    @Test
    fun `B2 duplicate and concurrent overlapping confirmations never consume the same credential twice`() = runBlocking {
        val dsFile = File(tempFolder.newFolder("b2_dedup"), "phase1_dedup.preferences_pb")
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefs = AppPreferencesRepository(newDataStore(dsFile, dsScope))
        val pfm = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt").getOrThrow() }
        val coord = Phase1AuthStateCoordinator(
            prefs = prefs,
            passwordFileManager = pfm,
            rotatingAuthEngine = RotatingAuthEngine(pfm),
            scope = appScope
        )
        coord.startHydration()
        coord.awaitHydratedSettings().getOrThrow()

        // 1. Exact duplicate confirmation ID (replayed pairing authorization)
        val (s1, adv1) = coord.commitConfirmedRotationForPc("pc_demo_001", "pair:pc_demo_001:req_dup", DynamicRotationState(2, 0))
        val (s2, adv2) = coord.commitConfirmedRotationForPc("pc_demo_001", "pair:pc_demo_001:req_dup", DynamicRotationState(2, 0))
        val (s3, adv3) = coord.commitConfirmedRotationForPc("pc_demo_001", "pair:pc_demo_001:req_dup", DynamicRotationState(11, 1))
        assertTrue(adv1)
        assertEquals(DynamicRotationState(11, 1), s1)
        assertFalse("Duplicate confirmation must not advance", adv2)
        assertEquals(DynamicRotationState(11, 1), s2)
        assertFalse("Same confirmationId must never advance even with updated stateUsed", adv3)
        assertEquals(DynamicRotationState(11, 1), s3)

        // 2. Concurrent overlapping pairing + handshake confirmations built on the SAME stateUsed=(11, 1)
        val sharedStateUsed = coord.resolveRotationStateForPc("pc_demo_001").getOrThrow()
        assertEquals(DynamicRotationState(11, 1), sharedStateUsed)

        val concurrentResults = listOf(
            async(Dispatchers.Default) {
                coord.commitConfirmedRotationForPc("pc_demo_001", "pair:pc_demo_001:req_overlap", sharedStateUsed)
            },
            async(Dispatchers.Default) {
                coord.commitConfirmedRotationForPc("pc_demo_001", "hs:pc_demo_001:sess_overlap", sharedStateUsed)
            },
            async(Dispatchers.Default) {
                coord.commitConfirmedRotationForPc("pc_demo_001", "hs:pc_demo_001:sess_overlap_2", sharedStateUsed)
            }
        ).awaitAll()

        val advancedCount = concurrentResults.count { it.second }
        assertEquals("Exactly ONE overlapping confirmation may consume position 11", 1, advancedCount)
        assertEquals(DynamicRotationState(17, 2), coord.resolveRotationStateForPc("pc_demo_001").getOrThrow())
        assertEquals(PersistedPcRotationState(17, 2), prefs.settingsFlow.first().rotationStateByPc["pc_demo_001"])

        appScope.cancel()
        dsScope.cancel()
    }

    @Test
    fun `B2 legacy global rotation migration is atomic and idempotent for 1 PC and fails closed when ambiguous`() = runBlocking {
        val legacyPosKey = intPreferencesKey("persisted_rotation_position")
        val legacyJumpKey = intPreferencesKey("persisted_rotation_jump_index")
        val pinnedKeysKey = stringPreferencesKey("pinned_pc_public_keys_json")

        // --- Subcase A: Single pinned PC + legacy global keys -> atomic, idempotent migration ---
        val fileSingle = File(tempFolder.newFolder("b2_mig_single"), "single.preferences_pb")
        val seedScopeA = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val seedDsA = newDataStore(fileSingle, seedScopeA)
        seedDsA.edit { p ->
            p[pinnedKeysKey] = """{"pc_solo":"$expectedPcPubB64"}"""
            p[legacyPosKey] = 17
            p[legacyJumpKey] = 2
        }
        seedScopeA.cancel()
        delay(50)

        val appScopeA1 = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScopeA1 = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefsA1 = AppPreferencesRepository(newDataStore(fileSingle, dsScopeA1))
        val pfmA1 = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt").getOrThrow() }
        val coordA1 = Phase1AuthStateCoordinator(prefsA1, pfmA1, RotatingAuthEngine(pfmA1), appScopeA1)
        coordA1.startHydration()
        val settingsA1 = coordA1.awaitHydratedSettings().getOrThrow()

        assertNull("Single-PC migration must succeed without error", coordA1.legacyRotationMigrationError.value)
        assertFalse("Legacy global keys must be cleared atomically", settingsA1.hasLegacyGlobalRotationState)
        assertEquals(PersistedPcRotationState(17, 2), settingsA1.rotationStateByPc["pc_solo"])
        assertEquals(DynamicRotationState(17, 2), coordA1.resolveRotationStateForPc("pc_solo").getOrThrow())

        // Verify idempotency on restart
        appScopeA1.cancel()
        dsScopeA1.cancel()
        delay(50)

        val appScopeA2 = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScopeA2 = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefsA2 = AppPreferencesRepository(newDataStore(fileSingle, dsScopeA2))
        val pfmA2 = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt").getOrThrow() }
        val coordA2 = Phase1AuthStateCoordinator(prefsA2, pfmA2, RotatingAuthEngine(pfmA2), appScopeA2)
        coordA2.startHydration()
        val settingsA2 = coordA2.awaitHydratedSettings().getOrThrow()

        assertNull(coordA2.legacyRotationMigrationError.value)
        assertFalse(settingsA2.hasLegacyGlobalRotationState)
        assertEquals(PersistedPcRotationState(17, 2), settingsA2.rotationStateByPc["pc_solo"])
        appScopeA2.cancel()
        dsScopeA2.cancel()

        // --- Subcase B: Multiple pinned PCs (>1) + legacy global keys -> FAIL CLOSED, never guess ---
        val fileMulti = File(tempFolder.newFolder("b2_mig_multi"), "multi.preferences_pb")
        val seedScopeB = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val seedDsB = newDataStore(fileMulti, seedScopeB)
        seedDsB.edit { p ->
            p[pinnedKeysKey] = """{"pc_alpha":"$expectedPcPubB64","pc_beta":"$expectedApkPubB64"}"""
            p[legacyPosKey] = 11
            p[legacyJumpKey] = 1
        }
        seedScopeB.cancel()
        delay(50)

        val appScopeB = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScopeB = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefsB = AppPreferencesRepository(newDataStore(fileMulti, dsScopeB))
        val pfmB = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt").getOrThrow() }
        val coordB = Phase1AuthStateCoordinator(prefsB, pfmB, RotatingAuthEngine(pfmB), appScopeB)
        coordB.startHydration()
        val settingsB = coordB.awaitHydratedSettings().getOrThrow()

        assertNotNull("Ambiguous multi-PC legacy state must set migration error", coordB.legacyRotationMigrationError.value)
        assertTrue("Legacy keys must NOT be destroyed on ambiguous failure", settingsB.hasLegacyGlobalRotationState)
        assertTrue("Must never fabricate per-PC entries when ambiguous", settingsB.rotationStateByPc.isEmpty())
        assertTrue("Proof for pc_alpha must fail closed", coordB.buildRotatingProofForPc("pc_alpha", apkId, "req_a", "n_a").isFailure)
        assertTrue("Proof for pc_beta must fail closed", coordB.buildRotatingProofForPc("pc_beta", apkId, "req_b", "n_b").isFailure)
        val (_, commitBlocked) = coordB.commitConfirmedRotationForPc("pc_alpha", "pair:pc_alpha:1", DynamicRotationState(11, 1))
        assertFalse("Commit must fail closed when ambiguous", commitBlocked)
        appScopeB.cancel()
        dsScopeB.cancel()

        // --- Subcase C: Zero pinned PCs + non-default legacy (11, 1) -> FAIL CLOSED ---
        val fileZeroNonDefault = File(tempFolder.newFolder("b2_mig_zero_nd"), "zero_nd.preferences_pb")
        val seedScopeC = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        newDataStore(fileZeroNonDefault, seedScopeC).edit { p ->
            p[legacyPosKey] = 11
            p[legacyJumpKey] = 1
        }
        seedScopeC.cancel()
        delay(50)

        val appScopeC = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScopeC = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefsC = AppPreferencesRepository(newDataStore(fileZeroNonDefault, dsScopeC))
        val pfmC = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt").getOrThrow() }
        val coordC = Phase1AuthStateCoordinator(prefsC, pfmC, RotatingAuthEngine(pfmC), appScopeC)
        coordC.startHydration()
        coordC.awaitHydratedSettings().getOrThrow()

        assertNotNull("Orphan non-default legacy state must fail closed", coordC.legacyRotationMigrationError.value)
        assertTrue(coordC.buildRotatingProofForPc("pc_new", apkId, "req_c", "n_c").isFailure)
        appScopeC.cancel()
        dsScopeC.cancel()

        // --- Subcase D: Zero pinned PCs + default legacy (2, 0) -> cleanly clears legacy keys ---
        val fileZeroDefault = File(tempFolder.newFolder("b2_mig_zero_def"), "zero_def.preferences_pb")
        val seedScopeD = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        newDataStore(fileZeroDefault, seedScopeD).edit { p ->
            p[legacyPosKey] = 2
            p[legacyJumpKey] = 0
        }
        seedScopeD.cancel()
        delay(50)

        val appScopeD = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScopeD = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefsD = AppPreferencesRepository(newDataStore(fileZeroDefault, dsScopeD))
        val pfmD = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt").getOrThrow() }
        val coordD = Phase1AuthStateCoordinator(prefsD, pfmD, RotatingAuthEngine(pfmD), appScopeD)
        coordD.startHydration()
        val settingsD = coordD.awaitHydratedSettings().getOrThrow()

        assertNull("Default legacy state with 0 PCs should clear cleanly", coordD.legacyRotationMigrationError.value)
        assertFalse(settingsD.hasLegacyGlobalRotationState)
        assertEquals(DynamicRotationState(2, 0), coordD.resolveRotationStateForPc("pc_fresh").getOrThrow())
        appScopeD.cancel()
        dsScopeD.cancel()
    }

    @Test
    fun `Section 17 cryptographic test vectors and 2-9-6 jump sequence remain unchanged byte-for-byte`() {
        // Jump sequence & initial position invariant
        assertEquals(2, ProtocolConfig.PASSFILE_ROTATION_INITIAL_POSITION)
        assertEquals(listOf(9, 6, 2), ProtocolConfig.PASSFILE_DYNAMIC_JUMP_OFFSETS.toList())

        val s0 = DynamicRotationState.initial(54)
        assertEquals(DynamicRotationState(2, 0), s0)
        val s1 = s0.nextStep(54)
        assertEquals(DynamicRotationState(11, 1), s1)
        val s2 = s1.nextStep(54)
        assertEquals(DynamicRotationState(17, 2), s2)
        val s3 = s2.nextStep(54)
        assertEquals(DynamicRotationState(19, 0), s3)

        // Key derivations
        val apkPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(apkEd25519Seed))
        val pcPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        val pcX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(pcX25519Priv)
        val clientX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(clientX25519Priv)

        assertEquals(expectedApkPubB64, apkPubB64)
        assertEquals(expectedPcPubB64, pcPubB64)
        assertEquals(expectedPcX25519PubB64, pcX25519.publicKeyBase64)
        assertEquals(expectedClientX25519PubB64, clientX25519.publicKeyBase64)

        // Vector 1: register_apk Ed25519 signature
        val regTranscript = AuthCryptoEngine.registerApkTranscript(apkId, "nonce_challenge_12345678", 1700000000L)
        assertEquals("REMOTE296:REGISTER:apk:apk_demo_001:nonce_challenge_12345678:1700000000", String(regTranscript, StandardCharsets.UTF_8))
        val regSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, regTranscript))
        assertEquals("Q+9N0cc4G2Zhe9NRXqVYg3CrA76J7UvqyLtNml2jrmZyCpVnJGJgkWXEhwL/bP+S4Zoy5nQfyTud37WYgn8dCw==", regSigB64)
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, regTranscript, regSigB64))

        // Vector 2: first_connection_pairing_request Ed25519 signature
        val pairTranscript = AuthCryptoEngine.pairAuthTranscript(pcId, apkId, "req_pair_001", "nonce_pair_1234", 1700000000L)
        assertEquals("REMOTE296:PAIR_AUTH:pc_demo_001:apk_demo_001:req_pair_001:nonce_pair_1234:1700000000", String(pairTranscript, StandardCharsets.UTF_8))
        val pairSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, pairTranscript))
        assertEquals("DNt5oesNEk5ZeRIIr/2LSDaG0yRTeEFuNOybraW3hOQsjiiV/R+MTVzeZWo8d92MzNCeoWKvOH+AVjjQ4srzAA==", pairSigB64)
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, pairTranscript, pairSigB64))

        // Vector 3: Dynamic 2-9-6 rotating_credential_proof
        val rotatingProofHex = AuthCryptoEngine.computeDynamic296ProofHex(dummyRotatingCred.toCharArray(), apkId, "req_pair_001", "nonce_pair_1234")
        assertEquals("d1d07ce1c4211119987e42e61eae0322c924642c6b3ed4c2afa6b105ea86d52f", rotatingProofHex)

        // Vector 4: PC handshake Ed25519 signature
        val pcHsTranscript = AuthCryptoEngine.pcHandshakeSignatureTranscript(sessionId, pcId, apkId, pcX25519.publicKeyBase64, serverNonce, clientNonce)
        val pcHsSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(pcEd25519Seed, pcHsTranscript))
        assertEquals("OMmr7pvgnkD/IJLy6CZa8Moy8/RUmp1aybh9a2ASHDO4jhDjF9Crhovj+uCejvoMyBQaCrFgSoqzrFPDhMsOCA==", pcHsSigB64)
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(pcPubB64, pcHsTranscript, pcHsSigB64))

        // Vector 5: Client handshake Ed25519 signature
        val clientHsTranscript = AuthCryptoEngine.clientHandshakeSignatureTranscript(sessionId, apkId, pcId, clientX25519.publicKeyBase64, serverNonce, clientNonce)
        val clientHsSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, clientHsTranscript))
        assertEquals("hHp0MQHgySolnKCBgZcWjqQubgorB7aPLCdTbdz9QfWEa9RjFp+WRChsSoV6qenUMnYYxw51fj+PXxlsU/8mCw==", clientHsSigB64)
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, clientHsTranscript, clientHsSigB64))

        // Vector 6: Manual password PBKDF2-HMAC-SHA256 (120,000) + HMAC-SHA256 proof
        val manualProofHex = AuthCryptoEngine.computeManualPasswordProofHex(dummyManualPassword.toCharArray(), apkId, sessionId, serverNonce)
        assertEquals("aff78c21df6f0924c36e27c1b7320ff25a464084d8f7a7a235e90293fe30d9c8", manualProofHex)

        // Vectors 7-11: X25519 shared_secret + HKDF-SHA256 salt, transcript_hash, c2p_key, p2c_key
        val clientShared = clientX25519.computeSharedSecret(pcX25519.publicKeyBytes)
        val pcShared = pcX25519.computeSharedSecret(clientX25519.publicKeyBytes)
        assertArrayEquals(clientShared, pcShared)
        assertEquals("9e004098efc091d4ec2663b4e9f5cfd4d7064571690b4bea97ab146ab9f35056", clientShared.toLowerHex())

        val keys = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = clientShared,
            sessionId = sessionId,
            pcDeviceId = pcId,
            apkId = apkId,
            pcX25519PubB64 = pcX25519.publicKeyBase64,
            clientX25519PubB64 = clientX25519.publicKeyBase64,
            serverNonce = serverNonce,
            clientNonce = clientNonce,
            epoch = 1
        )
        assertEquals("a5161edd6cdb3cdfe9e1ea6905d30c15d5f793f707b6342fe1faa5a3b4b6a69f", keys.salt.toLowerHex())
        assertEquals("58a0d22e14449e02957d68bd643dc4e9da0d6e051fea13cc88cf2770397302b0", keys.transcriptHash.toLowerHex())
        assertEquals("50b6dfc0a0906b07dff0a6ac1cb4398162caa49c176e260fe09e35f750381ade", keys.c2pKey.toLowerHex())
        assertEquals("2eb70b3d9dc8454c602075e495d852ae4426f603fbff9e755225433a15083a3c", keys.p2cKey.toLowerHex())

        // Vector 12: AES-256-GCM encrypted_credentials (epoch=1, direction="c2p", seq=1) & p2c + replay lock
        val plaintext = AuthCryptoEngine.buildEncryptedCredentialsPlaintext(manualProofHex, null)
        assertEquals(
            """{"manual_password_proof":"aff78c21df6f0924c36e27c1b7320ff25a464084d8f7a7a235e90293fe30d9c8","rotating_credential_proof":null}""",
            String(plaintext, StandardCharsets.UTF_8)
        )
        val clientChannel = AuthCryptoEngine.createClientSessionChannel(keys, sessionId, epoch = 1)
        val pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(keys, sessionId, epoch = 1)

        val envelope = clientChannel.encrypt(plaintext)
        assertEquals("AAABAQAAAAAAAAAB", envelope.nonceBase64)
        assertEquals("000001010000000000000001", Base64.decode(envelope.nonceBase64).toLowerHex())
        assertEquals("REMOTE296|2.0|sess_demo_001|c2p|1|1", AuthCryptoEngine.buildAad(sessionId, "c2p", 1, 1L))
        assertEquals(
            "EAOH3JtZ995uZ5SVzLLv33L6dVIbPLF2lxAaE/On0R14HNfzT23u24q1DV+9QNpV+w53BC8b5m2yEZUVgTY4eZWW7ZVTFeX88uAAnKCbwWoLCZtTCxtHAuBWGFvOrAH7RjTnwr/Eho61G3VzyyCiTbiptnRm7l4E6jtMsVEL/l08xaFtL58uXMISeGX7",
            envelope.ciphertextBase64
        )
        val rawCtWithTag = Base64.decode(envelope.ciphertextBase64)
        assertEquals("0bfe5d3cc5a16d2f9f2e5cc2127865fb", rawCtWithTag.copyOfRange(rawCtWithTag.size - 16, rawCtWithTag.size).toLowerHex())
        assertArrayEquals(plaintext, pcChannel.decrypt(envelope))

        val pcRespPlain = """{"protocol":"REMOTE296","version":"2.0","request_id":"req_1","ok":true,"action":"agent.status","data":{},"error":null}"""
            .toByteArray(StandardCharsets.UTF_8)
        val pcEnvelope = pcChannel.encrypt(pcRespPlain)
        assertEquals("000001020000000000000001", Base64.decode(pcEnvelope.nonceBase64).toLowerHex())
        assertArrayEquals(pcRespPlain, clientChannel.decrypt(pcEnvelope))

        try {
            clientChannel.decrypt(pcEnvelope)
            fail("Expected replay rejection")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("Replay", ignoreCase = true))
        }
        assertFalse(clientChannel.isValid())

        keys.zeroSensitiveMaterial()
        clientChannel.destroy()
        pcChannel.destroy()
    }

    @Test
    fun `configurable rotation pattern supports default 296 and custom 169, 357, 999 steps cleanly`() {
        // Default 296 -> initial=2, jumps=[9, 6, 2]
        assertEquals("296", DynamicRotationPattern.DEFAULT_RAW)
        assertEquals(listOf(2, 9, 6), DynamicRotationPattern.DEFAULT.stepDigits)
        assertEquals(listOf(9, 6, 2), DynamicRotationPattern.DEFAULT.jumpOffsets.toList())
        assertEquals(listOf(2, 11, 17, 19, 28, 34), DynamicRotationState.generateSequence(50, 6, "296"))

        // Custom 169 -> step jumps 1, 6, 9 => positions 1 -> (+6) 7 -> (+9) 16 -> (+1) 17 -> (+6) 23 -> (+9) 32
        val p169 = DynamicRotationPattern.parse("169").getOrThrow()
        assertEquals(listOf(1, 6, 9), p169.stepDigits)
        assertEquals(listOf(6, 9, 1), p169.jumpOffsets.toList())
        assertEquals(listOf(1, 7, 16, 17, 23, 32), DynamicRotationState.generateSequence(50, 6, "169"))

        // Custom 357 -> step jumps 3, 5, 7 => positions 3 -> (+5) 8 -> (+7) 15 -> (+3) 18 -> (+5) 23 -> (+7) 30
        val p357 = DynamicRotationPattern.parse("357").getOrThrow()
        assertEquals(listOf(3, 5, 7), p357.stepDigits)
        assertEquals(listOf(5, 7, 3), p357.jumpOffsets.toList())
        assertEquals(listOf(3, 8, 15, 18, 23, 30), DynamicRotationState.generateSequence(50, 6, "357"))

        // Repeated digits 999 -> 9, 18, 27, 36, 45, 4 (wrap modulo 50)
        val p999 = DynamicRotationPattern.parse("999").getOrThrow()
        assertEquals(listOf(9, 9, 9), p999.stepDigits)
        assertEquals(listOf(9, 18, 27, 36, 45, 4), DynamicRotationState.generateSequence(50, 6, "999"))
        assertEquals(1, DynamicRotationState.jumpIndexForOffset(9, "999", expectedJumpIndex = 1))
        assertEquals(2, DynamicRotationState.jumpIndexForOffset(9, "999", expectedJumpIndex = 2))
    }

    @Test
    fun `invalid rotation patterns are rejected and corrupted DataStore values fall back to default 296`() = runBlocking {
        val dsFile = File(tempFolder.newFolder("rot_invalid"), "rot_invalid.preferences_pb")
        val dsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val ds = newDataStore(dsFile, dsScope)
        val prefs = AppPreferencesRepository(ds)

        // Fresh install defaults to 296
        assertEquals("296", prefs.settingsFlow.first().rotationPattern)

        // Save valid custom pattern first
        assertTrue(prefs.setRotationPattern("357").isSuccess)
        assertEquals("357", prefs.settingsFlow.first().rotationPattern)

        // Reject invalid inputs (zero, wrong length, letters, empty, whitespace, symbols)
        val invalidInputs = listOf("012", "000", "109", "12", "1234", "abc", "", "2a6", " 296", "2-9", "29*")
        for (bad in invalidInputs) {
            assertFalse("Must reject '$bad'", DynamicRotationPattern.isValid(bad))
            val res = prefs.setRotationPattern(bad)
            assertTrue("setRotationPattern('$bad') must fail", res.isFailure)
            assertEquals(
                "Enter exactly 3 digits using numbers 1\u20139. Zero is not allowed.",
                res.exceptionOrNull()?.message
            )
            // Previously saved valid pattern must remain untouched
            assertEquals("357", prefs.settingsFlow.first().rotationPattern)
        }
        assertFalse(DynamicRotationPattern.isValid(null))

        // Corrupted on-disk value falls back safely to default 296 without throwing
        ds.updateData { raw ->
            raw.toMutablePreferences().apply {
                this[stringPreferencesKey("rotation_pattern")] = "0bad"
            }
        }
        assertEquals("296", prefs.settingsFlow.first().rotationPattern)
        dsScope.cancel()
    }

    @Test
    fun `custom pattern persists across restart, keeps per-PC isolation, and honors mid-auth immutable snapshot`() = runBlocking {
        val dsFile = File(tempFolder.newFolder("rot_custom_coord"), "rot_custom_coord.preferences_pb")
        val passBytes = buildPassFileBytes(50)

        // Session 1: configure pattern 169, advance pc_a once, keep pc_b untouched
        val appScope1 = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScope1 = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefs1 = AppPreferencesRepository(newDataStore(dsFile, dsScope1))
        val pfm1 = PasswordFileManager().apply { loadFromBytes(passBytes, "pass.txt").getOrThrow() }
        val coord1 = Phase1AuthStateCoordinator(
            prefs = prefs1,
            passwordFileManager = pfm1,
            rotatingAuthEngine = RotatingAuthEngine(pfm1),
            scope = appScope1
        )
        coord1.startHydration()
        assertEquals("296", coord1.awaitHydratedSettings().getOrThrow().rotationPattern)

        // Persist custom pattern 169 and update coordinator settings
        assertEquals("169", prefs1.setRotationPattern("169").getOrThrow())
        coord1.updateLatestSettings { it.copy(rotationPattern = "169") }

        val proofA1 = coord1.buildRotatingProofForPc("pc_a", apkId, "req_a1", "nonce_a1").getOrThrow()
        assertEquals("169", proofA1.stateUsed.pattern)
        assertEquals(1, proofA1.position1Based)
        val expectedA1 = AuthCryptoEngine.computeDynamic296ProofHex(
            pfm1.getEntryCopyAtPosition(1)!!, apkId, "req_a1", "nonce_a1"
        )
        assertEquals(expectedA1, proofA1.proofHex)

        // Mid-auth pattern change from 169 -> 357 while req_a1 is in flight!
        assertEquals("357", prefs1.setRotationPattern("357").getOrThrow())
        coord1.updateLatestSettings { it.copy(rotationPattern = "357") }

        // Confirming req_a1 MUST finish using its original immutable 169 snapshot (pos 1 + 6 = 7, jumpIdx = 1)
        val (afterCommitA1, committedA1) = coord1.commitConfirmedRotationForPc(
            pcId = "pc_a",
            confirmationId = "pair:pc_a:req_a1",
            stateUsed = proofA1.stateUsed
        )
        assertTrue(committedA1)
        assertEquals(7, afterCommitA1.position)
        assertEquals(1, afterCommitA1.nextJumpIndex)
        assertEquals("357", afterCommitA1.pattern) // Subsequent ops adopt new saved pattern 357

        // Subsequent auth for pc_b (untouched) starts from new saved pattern 357 initial position = 3
        val proofB1 = coord1.buildRotatingProofForPc("pc_b", apkId, "req_b1", "nonce_b1").getOrThrow()
        assertEquals(3, proofB1.position1Based)
        assertEquals("357", proofB1.stateUsed.pattern)

        appScope1.cancel()
        dsScope1.cancel()
        delay(50)

        // Session 2: Restart -> pattern 357 and independent per-PC positions survive
        val appScope2 = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dsScope2 = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefs2 = AppPreferencesRepository(newDataStore(dsFile, dsScope2))
        val pfm2 = PasswordFileManager().apply { loadFromBytes(passBytes, "pass.txt").getOrThrow() }
        val coord2 = Phase1AuthStateCoordinator(
            prefs = prefs2,
            passwordFileManager = pfm2,
            rotatingAuthEngine = RotatingAuthEngine(pfm2),
            scope = appScope2
        )
        coord2.startHydration()
        val settings2 = coord2.awaitHydratedSettings().getOrThrow()
        assertEquals("357", settings2.rotationPattern)
        val stateA2 = coord2.resolveRotationStateForPc("pc_a").getOrThrow()
        assertEquals(7, stateA2.position)
        assertEquals(1, stateA2.nextJumpIndex)
        assertEquals(7, stateA2.nextJumpOffset) // jumpOffsets[1] for pattern 357 is 7
        val stateB2 = coord2.resolveRotationStateForPc("pc_b").getOrThrow()
        assertEquals(3, stateB2.position)
        assertEquals(0, stateB2.nextJumpIndex)
        assertEquals(5, stateB2.nextJumpOffset)

        appScope2.cancel()
        dsScope2.cancel()
    }

    @Test
    fun `rotation pattern is redacted from diagnostics logs and absent from wire payloads`() {
        val captured = mutableListOf<String>()
        AuthDiagnosticsLogger.testSink = { _, _, msg -> captured.add(msg) }
        try {
            AuthDiagnosticsLogger.info(
                event = "rotation_check",
                fields = mapOf(
                    "rotation_pattern" to "169",
                    "pattern" to "357",
                    "jump_offset" to "9",
                    "pc_id" to "pc_demo_001"
                )
            )
            assertEquals(1, captured.size)
            val logged = captured.single()
            assertFalse(logged.contains("169"))
            assertFalse(logged.contains("357"))
            assertTrue(logged.contains("rotation_pattern=[REDACTED]"))
            assertTrue(logged.contains("pattern=[REDACTED]"))
            assertTrue(logged.contains("jump_offset=[REDACTED]"))
            assertTrue(DynamicRotationPattern.parse("169").getOrThrow().toString().contains("***"))
            assertFalse(DynamicRotationPattern.parse("169").getOrThrow().toString().contains("169"))
        } finally {
            AuthDiagnosticsLogger.testSink = null
        }

        // Encrypted credentials payload never includes any plaintext rotation pattern field
        val credJson = String(
            AuthCryptoEngine.buildEncryptedCredentialsPlaintext("a".repeat(64), "b".repeat(64)),
            StandardCharsets.UTF_8
        )
        assertFalse(credJson.contains("rotation_pattern"))
        assertFalse(credJson.contains("pattern"))
    }
}
