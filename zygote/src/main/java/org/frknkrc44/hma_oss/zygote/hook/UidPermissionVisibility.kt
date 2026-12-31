package org.frknkrc44.hma_oss.zygote.hook

/**
 * Apply PMS UID permission visibility enforcement to scoped, same-user application queries.
 *
 * Intentionally decoupled from the userspace seccomp UID filter toggle so Android 15+
 * IPackageManagerBase.checkUidPermission stays protected even when userspace seccomp
 * is disabled or yielded to the Tosya kernel module.
 */
internal object UidPermissionVisibility {
    inline fun shouldDeny(
        callerUid: Int,
        targetUid: Int?,
        hasVisiblePackages: () -> Boolean,
        hasScopedCaller: () -> Boolean,
    ): Boolean {
        if (targetUid == null ||
            callerUid % 100000 !in 10000..19999 || targetUid % 100000 !in 10000..19999 ||
            callerUid == targetUid || callerUid / 100000 != targetUid / 100000) return false
        return hasScopedCaller() && !hasVisiblePackages()
    }
}
