package com.astra.mobile.security

import android.net.Uri

/** Fail-closed deep-link authorization matching the shared backend contract. */
object AstraDeepLinkGuard {
    private val allowedPath = Regex("^/(tasks|audit|settings)(/[A-Za-z0-9._-]{1,64})?$")
    private val forbiddenQuery = setOf("tenant", "tenant_id", "identity", "identity_id", "actor_id")
    private val roleAccess = mapOf(
        "tasks" to setOf("developer", "reviewer", "operator", "admin"),
        "audit" to setOf("reviewer", "operator", "admin"),
        "settings" to setOf("admin")
    )

    fun authorize(raw: String, role: String): String? {
        if (raw.length > 2048 || raw.any { it.code < 32 }) return null
        val uri = try {
            Uri.parse(raw)
        } catch (error: Exception) {
            return null
        }
        if (uri.scheme != "astra") return null
        if (!uri.userInfo.isNullOrEmpty() || uri.port != -1) return null
        if (uri.fragment != null) return null
        val path = if (uri.host.isNullOrEmpty()) uri.path ?: "" else "/${uri.host}${uri.path ?: ""}"
        if (!allowedPath.matches(path) || path.contains("..") || path.contains("\\")) return null
        for (name in uri.queryParameterNames) {
            if (forbiddenQuery.contains(name.lowercase())) return null
        }
        val base = path.trim('/').substringBefore('/')
        val allowedRoles = roleAccess[base] ?: return null
        return if (allowedRoles.contains(role)) path else null
    }
}
