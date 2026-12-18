package com.example

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.example.data.prefs.AppPreferencesRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import java.io.File
import java.util.UUID

/**
 * Creates a uniquely-named, isolated [AppPreferencesRepository] backed by a dedicated temporary
 * Jetpack DataStore file.
 *
 * Eliminates cross-test `Context.remote296DataStore` singleton contention and Windows NTFS
 * `DataStore FileStorage IOException` rename/lock collisions when multiple Robolectric tests
 * run sequentially or in parallel within the same Gradle test worker JVM.
 */
internal class IsolatedTestPreferences(
    val prefs: AppPreferencesRepository,
    private val dsScope: CoroutineScope,
    val file: File
) {
    fun close() {
        dsScope.cancel()
    }
}

internal fun createIsolatedTestPreferences(
    prefix: String = "nexus_test_prefs"
): IsolatedTestPreferences {
    val root = File(System.getProperty("java.io.tmpdir"), "nexus296_test_ds")
    root.mkdirs()
    val uniqueDir = File(root, "${prefix}_${UUID.randomUUID().toString().take(12)}")
    uniqueDir.mkdirs()
    val file = File(uniqueDir, "settings.preferences_pb")
    val dsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val store = PreferenceDataStoreFactory.create(
        scope = dsScope,
        produceFile = { file }
    )
    return IsolatedTestPreferences(
        prefs = AppPreferencesRepository(store),
        dsScope = dsScope,
        file = file
    )
}
