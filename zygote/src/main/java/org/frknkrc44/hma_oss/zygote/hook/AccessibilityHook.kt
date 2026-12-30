package org.frknkrc44.hma_oss.zygote.hook

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.pm.ParceledListSlice
import android.os.Build
import android.os.IBinder
import android.os.IInterface
import android.provider.Settings
import icu.nullptr.hidemyapplist.common.Utils.getCallingUser
import icu.nullptr.hidemyapplist.common.Utils.getPackageName
import icu.nullptr.hidemyapplist.common.settings_presets.AccessibilityPreset
import org.frknkrc44.hma_oss.zygote.util.ContextUtils.application
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.ServiceUtils.binderLocalScope
import org.frknkrc44.hma_oss.zygote.util.SettingsFilterUtils
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.dumpArgs
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.returnType
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.ACCESSIBILITY_SERVICE_CLASS

class AccessibilityHook : IFrameworkHook {
    override val TAG = "AccessibilityHook"

    private val globalUserIds = arrayOf(-2, -3)
    private val allowedUserIds get() = arrayOf(getCallingUser()) + globalUserIds

    private val userClients = mutableMapOf<Int, MutableSet<IBinder>>()
    private val globalClients = mutableSetOf<IBinder>()

    override fun load() {
        hooker.apply {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                hookAfter(
                    ACCESSIBILITY_SERVICE_CLASS,
                    "getInstalledAccessibilityServiceList",
                ) { methodName, frame, hookData ->
                    val callingApps = getPackagesForUidLocal()
                    if (callingApps.isEmpty()) return@hookAfter

                    val caller = callingApps.firstOrNull {
                        callerIsSpoofed(it) || service.isHookEnabled(it)
                    } ?: return@hookAfter

                    val returnedList = extractServiceList(hookData.result) ?: return@hookAfter
                    val newList = returnedList.filterNotTo(ArrayList()) { accInfo ->
                        val pkg = extractPackageName(accInfo)
                        pkg != null && service.shouldHide(caller, pkg)
                    }

                    val count = returnedList.size - newList.size
                    if (count > 0) {
                        logD(TAG) { "@$methodName returning filtered list ($count hidden) for ${callingApps.contentToString()}" }
                        hookData.result = wrapServiceList(frame.returnType, newList)
                        service.increaseSettingsFilterCount(caller, count)
                    }
                }
            }

            hookAfter(
                ACCESSIBILITY_SERVICE_CLASS,
                "getEnabledAccessibilityServiceList",
            ) { methodName, frame, hookData ->
                val callingApps = getPackagesForUidLocal()
                if (callingApps.isEmpty()) return@hookAfter

                val spoofedCaller = callingApps.firstOrNull { callerIsSpoofed(it) }
                if (spoofedCaller != null) {
                    logD(TAG) { "@$methodName returning empty list for ${callingApps.contentToString()}" }
                    hookData.result = wrapServiceList(frame.returnType, ArrayList())
                    service.increaseSettingsFilterCount(spoofedCaller)
                    return@hookAfter
                }

                // Even without AccessibilityPreset, strip hidden packages from enabled a11y services
                // because AOSP getEnabledAccessibilityServiceList does not call pm.filterAppAccess().
                val scopedCaller = callingApps.firstOrNull { service.isHookEnabled(it) } ?: return@hookAfter
                val returnedList = extractServiceList(hookData.result) ?: return@hookAfter
                if (returnedList.isEmpty()) return@hookAfter

                val newList = returnedList.filterNotTo(ArrayList()) { accInfo ->
                    val pkg = extractPackageName(accInfo)
                    pkg != null && service.shouldHide(scopedCaller, pkg)
                }

                val removed = returnedList.size - newList.size
                if (removed > 0) {
                    logD(TAG) { "@$methodName filtered $removed hidden service(s) for $scopedCaller" }
                    hookData.result = wrapServiceList(frame.returnType, newList)
                    service.increaseSettingsFilterCount(scopedCaller, removed)
                }
            }

            @Suppress("FoldInitializerAndIfToElvis")
            hookBefore(
                ACCESSIBILITY_SERVICE_CLASS,
                "addClient",
            ) { _, frame, hookData ->
                val args = frame.dumpArgs()
                val callback = args[1]
                if (callback == null) return@hookBefore

                val userId = args[2] as Int
                if (userId !in allowedUserIds) return@hookBefore

                val caller = getPackagesForUidLocal().firstOrNull { shouldSuppressClientState(it) }
                if (caller != null) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        (callback as? IInterface)?.asBinder()?.let {
                            try {
                                it.linkToDeath({ getClients(userId).remove(it) }, 0)
                                getClients(userId).add(it)
                            } catch (_: Throwable) {}
                        }
                    }

                    hookData.result = 0L
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                @Suppress("FoldInitializerAndIfToElvis")
                hookAfter(
                    ACCESSIBILITY_SERVICE_CLASS,
                    "removeClient",
                    handleAfterThrows = true,
                ) { _, frame, hookData ->
                    val args = frame.dumpArgs()
                    val callback = args[1]
                    if (callback == null) return@hookAfter

                    val userId = args[2] as Int
                    if (userId !in allowedUserIds) return@hookAfter

                    val binder = (callback as? IInterface)?.asBinder() ?: return@hookAfter
                    if (getClients(userId).remove(binder)) {
                        hookData.throwable = null
                        hookData.result = true
                    }
                }
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun extractServiceList(result: Any?): List<AccessibilityServiceInfo>? = when (result) {
        is List<*> -> result as? List<AccessibilityServiceInfo>
        is ParceledListSlice<*> -> result.list as? List<AccessibilityServiceInfo>
        else -> null
    }

    private fun wrapServiceList(returnType: Class<*>, list: ArrayList<AccessibilityServiceInfo>): Any =
        if ("Parcel" in returnType.simpleName) ParceledListSlice(list) else list

    private fun extractPackageName(info: AccessibilityServiceInfo): String? {
        runCatching { info.resolveInfo?.getPackageName() }.getOrNull()?.takeIf { it.isNotEmpty() }?.let { return it }
        val id = info.id ?: return null
        ComponentName.unflattenFromString(id)?.packageName?.takeIf { it.isNotEmpty() }?.let { return it }
        return id.substringBefore('/').takeIf { it.isNotEmpty() }
    }

    private fun getClients(userId: Int): MutableSet<IBinder> {
        return if (userId in globalUserIds) {
            globalClients
        } else {
            userClients.computeIfAbsent(userId) { mutableSetOf() }
        }
    }

    private fun callerIsSpoofed(caller: String) =
        getEnabledSettingsPresets(caller).contains(AccessibilityPreset.NAME)

    private fun shouldSuppressClientState(caller: String) =
        callerIsSpoofed(caller) || (service.isHookEnabled(caller) && allEnabledAccessibilityServicesHidden(caller))

    private fun allEnabledAccessibilityServicesHidden(caller: String): Boolean {
        val rawServices = binderLocalScope {
            runCatching {
                Settings.Secure.getString(
                    application.contentResolver,
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
                )
            }.getOrNull()
        }
        val res = SettingsFilterUtils.filterColonSeparatedComponents(rawServices) { pkg ->
            service.shouldHide(caller, pkg)
        }
        return res.changed && res.value.isEmpty()
    }
}
