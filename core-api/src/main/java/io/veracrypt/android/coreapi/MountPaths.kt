package io.veracrypt.android.coreapi

/** Pure path validation shared by Android's two read-only providers. */
object MountPaths {
    private const val MAX_PATH_LENGTH = 4096

    fun isCanonical(path: String, allowRoot: Boolean = true): Boolean {
        if (path == "/") return allowRoot
        if (!path.startsWith('/') || path.endsWith('/') ||
            path.length > MAX_PATH_LENGTH || '\u0000' in path) return false
        return path.substring(1).split('/').none { it.isEmpty() || it == "." || it == ".." }
    }

    fun documentId(namespace: String, path: String): String {
        require(namespace.isNotEmpty() && ':' !in namespace)
        require(isCanonical(path))
        return "$namespace:$path"
    }

    fun resolveDocumentId(namespace: String, documentId: String): String? {
        if (namespace.isEmpty() || ':' in namespace) return null
        val prefix = "$namespace:"
        if (!documentId.startsWith(prefix)) return null
        val path = documentId.substring(prefix.length)
        return path.takeIf { isCanonical(it) }
    }

    fun isStrictDescendant(parent: String, child: String): Boolean {
        if (!isCanonical(parent) || !isCanonical(child) || parent == child) return false
        val prefix = if (parent == "/") "/" else "$parent/"
        return child.startsWith(prefix)
    }
}
