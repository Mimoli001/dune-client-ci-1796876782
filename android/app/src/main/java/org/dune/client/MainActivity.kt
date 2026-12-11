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
        super.onCreate(savedInstanceState)
        // Keep the Slint surface inside the system-bar insets where the
        // platform allows it. The Slint Android backend may still draw
        // edge-to-edge (immersive), so the UI additionally receives the
        // navigation-bar inset explicitly (systemNavInsetBottomDp) and
        // pads the bottom navigation by that amount.
        WindowCompat.setDecorFitsSystemWindows(window, true)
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

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            WindowCompat.setDecorFitsSystemWindows(window, true)
        }
    }

    // Bottom system-bar inset in dp, read by Rust through JNI and fed
    // to the Slint layout so the bottom tab bar clears the system
    // navigation buttons even when the backend draws edge-to-edge.
    fun systemNavInsetBottomDp(): Int {
        val density = resources.displayMetrics.density
        val px = try {
            val insets = window.decorView.rootWindowInsets
            if (insets != null) {
                insets.getInsets(android.view.WindowInsets.Type.systemBars()).bottom
            } else {
                0
            }
        } catch (_: Exception) {
            0
        }
        val fromInsets = if (density > 0f) px / density else 0f
        if (fromInsets >= 1f) return fromInsets.toInt()
        val fallbackId = resources.getIdentifier("navigation_bar_height", "dimen", "android")
        if (fallbackId == 0) return 0
        val fallbackPx = resources.getDimensionPixelSize(fallbackId)
        return if (density > 0f) (fallbackPx / density).toInt() else 0
    }

    // Top system-bar (status bar) inset in dp, same JNI contract as
    // systemNavInsetBottomDp.
    fun systemNavInsetTopDp(): Int {
        val density = resources.displayMetrics.density
        val px = try {
            val insets = window.decorView.rootWindowInsets
            if (insets != null) {
                insets.getInsets(android.view.WindowInsets.Type.statusBars()).top
            } else {
                0
            }
        } catch (_: Exception) {
            0
        }
        val fromInsets = if (density > 0f) px / density else 0f
        if (fromInsets >= 1f) return fromInsets.toInt()
        val fallbackId = resources.getIdentifier("status_bar_height", "dimen", "android")
        if (fallbackId == 0) return 0
        val fallbackPx = resources.getDimensionPixelSize(fallbackId)
        return if (density > 0f) (fallbackPx / density).toInt() else 0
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
