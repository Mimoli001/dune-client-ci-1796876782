package org.dune.client

import android.app.Activity
import android.app.NativeActivity
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import org.dune.client.vpn.DuneVpnService

class MainActivity : NativeActivity() {
    companion object {
        // No explicit loadLibrary here: NativeActivity dlopens libdune_app,
        // whose DT_NEEDED entry loads libc++_shared.so from the APK lib dir.
        private const val VPN_CONSENT_REQUEST = 73
        private const val NOTIFICATION_PERMISSION_REQUEST = 74
        private const val NOTIFICATION_PERMISSION_ASKED = "notification_permission_asked"
        @Volatile var current: MainActivity? = null
            private set
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // Keep the Slint surface inside the system-bar insets. Without
        // this, targetSdk 35 edge-to-edge enforcement draws the app
        // under the navigation bar, hiding the bottom tab bar behind
        // the system buttons (and stealing its touches).
        WindowCompat.setDecorFitsSystemWindows(window, true)
        super.onCreate(savedInstanceState)
        current = this
        DuneVpnService.prepare = { ->
            val intent = VpnService.prepare(this)
            if (intent != null) {
                runOnUiThread { startActivityForResult(intent, VPN_CONSENT_REQUEST) }
            } else {
                DuneVpnService.onConsentResult(true)
            }
        }
        requestNotificationPermissionIfNeeded()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < 33) return
        val permission = android.Manifest.permission.POST_NOTIFICATIONS
        if (ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED) return
        val preferences = getSharedPreferences("dune_ui", MODE_PRIVATE)
        val asked = preferences.getBoolean(NOTIFICATION_PERMISSION_ASKED, false)
        // Ask once automatically, and again only when Android says a rationale
        // can be shown. This respects "don't ask again" and avoids a request loop.
        if (!asked || shouldShowRequestPermissionRationale(permission)) {
            preferences.edit().putBoolean(NOTIFICATION_PERMISSION_ASKED, true).apply()
            requestPermissions(arrayOf(permission), NOTIFICATION_PERMISSION_REQUEST)
        }
    }

    fun isSystemDarkMode(): Boolean =
        resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES

    fun isReduceMotionEnabled(): Boolean {
        val animator = Settings.Global.getFloat(contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        val transition = Settings.Global.getFloat(contentResolver, Settings.Global.TRANSITION_ANIMATION_SCALE, 1f)
        return animator == 0f || transition == 0f
    }

    override fun onDestroy() {
        if (current === this) current = null
        super.onDestroy()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_CONSENT_REQUEST) {
            DuneVpnService.onConsentResult(resultCode == Activity.RESULT_OK)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == DuneVpnService.ACTION_DISCONNECT) DuneVpnService.requestStop(this)
    }
}
