package com.example

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import com.example.ui.navigation.Remote296Root
import com.example.viewmodel.Remote296ViewModel

class MainActivity : ComponentActivity() {

    private lateinit var viewModel: Remote296ViewModel

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        // Foreground service continues safely even if notification permission is denied.
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)
        )
        val app = application as Remote296App
        viewModel = ViewModelProvider(
            this,
            Remote296ViewModel.Factory(app.repository)
        )[Remote296ViewModel::class.java]

        requestNotificationPermissionIfNeeded()

        setContent {
            Remote296Root(viewModel = viewModel)
        }
    }

    override fun onStart() {
        super.onStart()
        // Probe socket health and resume any desktop/window stream paused on backgrounding
        if (::viewModel.isInitialized) {
            viewModel.onAppForegrounded()
        }
    }

    override fun onStop() {
        super.onStop()
        // Release held keyboard modifiers/mouse buttons and apply configured background/screen-off behavior
        if (::viewModel.isInitialized) {
            viewModel.onAppBackgrounded()
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                runCatching {
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
        }
    }
}

