package io.github.evokelektrique.tunnelforge

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import androidx.core.content.IntentCompat

/** Receives PackageInstaller session status and post-update replacement broadcasts. Not exported. */
class AppUpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                AppUpdateInstaller.onInstallCompleted(context)
            }
            AppUpdateInstaller.ACTION_INSTALL_STATUS -> {
                handleInstallStatus(context, intent)
            }
            else -> return
        }
    }

    private fun handleInstallStatus(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirm = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
                if (confirm == null) {
                    AppUpdateInstaller.clearPendingUpdateInstall(context)
                    return
                }
                if (!AppForegroundTracker.isForeground()) {
                    AppUpdateInstaller.postPendingInstallNotification(context, confirm)
                    return
                }
                try {
                    context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                } catch (e: Exception) {
                    AppUpdateInstaller.postPendingInstallNotification(context, confirm)
                    AppLog.w(TAG, "update confirm launch failed, posted notification: ${e.message}")
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                AppUpdateInstaller.onInstallCompleted(context)
            }
            else -> {
                AppUpdateInstaller.clearPendingUpdateInstall(context)
                AppLog.w(TAG, "update install failed status=$status")
            }
        }
    }

    private companion object {
        const val TAG = "AppUpdateInstallReceiver"
    }
}
