package com.example

import android.app.Application
import com.example.crypto.AndroidKeystoreVault
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.PasswordFileManager
import com.example.data.Remote296Repository
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.network.RelayWebSocketClient
import android.os.Environment
import java.io.File

class Remote296App : Application() {

    lateinit var repository: Remote296Repository
        private set

    override fun onCreate() {
        super.onCreate()
        val vault = AndroidKeystoreVault(this)
        val identityManager = DeviceIdentityManager(vault)
        val prefs = AppPreferencesRepository(this)
        val database = Remote296Database.getInstance(this)
        val relayClient = RelayWebSocketClient(this)
        val passwordFileManager = PasswordFileManager()
        val scopedDownloadDir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            ?: File(filesDir, "downloads")
        repository = Remote296Repository(
            prefs = prefs,
            db = database,
            relayClient = relayClient,
            vault = vault,
            identityManager = identityManager,
            passwordFileManager = passwordFileManager,
            downloadDir = scopedDownloadDir,
            appContext = applicationContext
        )
    }

    override fun onTerminate() {
        super.onTerminate()
        if (::repository.isInitialized) {
            repository.shutdown()
        }
    }
}
