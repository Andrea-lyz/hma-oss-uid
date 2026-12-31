package org.frknkrc44.hma_oss.zygote.hook

import android.os.Binder
import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.setArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.LAUNCHER_APPS_IMPL_CLASS
import java.util.concurrent.atomic.AtomicReference

class LauncherAppsHook : IFrameworkHook {
    override val TAG = "LauncherAppsHook"

    private val lastFilteredApp: AtomicReference<String?> = AtomicReference(null)

    override fun load() {
        hooker.apply {
            // Rewrite hidden target package to null so LauncherAppsImpl delegates to the
            // same baseline buildAppMarketIntentSenderForUser(user) IntentSender path.
            hookBefore(
                arrayOf(LAUNCHER_APPS_IMPL_CLASS),
                arrayOf("getAppMarketActivityIntent"),
                3,
            ) { methodName, frame, _ ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM) return@hookBefore

                val targetPkg = frame.getArgument(2) as? String ?: return@hookBefore

                if (dataHolder.shouldHideFromUid(callingUid, targetPkg) == true) {
                    frame.setArgument(2, null)
                    service.increasePMFilterCount(callingUid)
                    logD(TAG) { "@$methodName caller cache: $callingUid, target: $targetPkg" }
                    return@hookBefore
                }

                val caller = getPackagesForUidLocal(callingUid).firstOrNull {
                    service.shouldHide(it, targetPkg)
                } ?: return@hookBefore

                frame.setArgument(2, null)
                val last = lastFilteredApp.getAndSet(caller)
                if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                logD(TAG) { "@$methodName: masked target $targetPkg for $callingUid ($caller)" }
                dataHolder.putShouldHideUidCache(callingUid, caller, targetPkg)
                service.increasePMFilterCount(caller)
            }
        }
    }
}
