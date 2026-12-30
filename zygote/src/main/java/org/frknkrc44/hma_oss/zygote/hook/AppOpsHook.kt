package org.frknkrc44.hma_oss.zygote.hook

import android.os.Binder
import android.os.Process
import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.APP_OPS_SERVICE_CLASS
import java.util.concurrent.atomic.AtomicReference

class AppOpsHook : IFrameworkHook {
    override val TAG = "AppOpsHook"

    private val lastFilteredApp = AtomicReference<String?>(null)

    override fun load() {
        hooker.hookAfter(
            arrayOf(APP_OPS_SERVICE_CLASS),
            arrayOf("getPackagesWithNonDefaultUidMode"),
            3,
        ) { methodName, _, hookData ->
            val callingUid = Binder.getCallingUid()
            if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                return@hookAfter
            }

            val result = hookData.result as? List<*> ?: return@hookAfter
            if (result.isEmpty()) return@hookAfter

            val caller = dataHolder.findCallerByUid(callingUid)
                ?: getPackagesForUidLocal(callingUid).firstOrNull { service.isHookEnabled(it) }
                ?: return@hookAfter

            val hidden = HashSet<String>()
            val filtered = ArrayList<Any?>(result.size)
            for (entry in result) {
                if (entry is String && service.shouldHide(caller, entry)) {
                    hidden.add(entry)
                } else {
                    filtered.add(entry)
                }
            }

            if (hidden.isNotEmpty()) {
                logD(TAG) { "@$methodName: ${hidden.size} entries filtered for $callingUid ($caller)" }
                val last = lastFilteredApp.getAndSet(caller)
                if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                hookData.result = filtered
                hidden.forEach {
                    dataHolder.putShouldHideUidCache(callingUid, caller, it)
                }
                service.increasePMFilterCount(caller, hidden.size)
            }
        }
    }
}
