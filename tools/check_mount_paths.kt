import io.veracrypt.android.coreapi.MountPaths

fun main() {
    val a = "mount-a"
    val b = "mount-b"
    val path = "/NESTED/hello-long-😀.txt"
    val id = MountPaths.documentId(a, path)
    check(MountPaths.resolveDocumentId(a, id) == path)
    check(MountPaths.resolveDocumentId(b, id) == null)
    check(MountPaths.resolveDocumentId(a, path) == null)
    check(MountPaths.resolveDocumentId(a, MountPaths.documentId(a, "/")) == "/")
    check(MountPaths.documentId(a, path) != MountPaths.documentId(b, path))
    for (malformed in listOf("", "abc", "//foo", "/foo/", "/foo/../bar", "/foo/./bar", "/foo//bar", "/foo\u0000bar", "/" + "x".repeat(4096))) {
        check(!MountPaths.isCanonical(malformed)) { "Accepted malformed path" }
        check(MountPaths.resolveDocumentId(a, "$a:$malformed") == null)
    }
    check(!MountPaths.isCanonical("/", allowRoot = false))
    check(MountPaths.isCanonical("/" + "x".repeat(4095)))
    check(MountPaths.isCanonical("/a:b%20.txt"))
    check(MountPaths.isStrictDescendant("/", path))
    check(MountPaths.isStrictDescendant("/NESTED", path))
    check(!MountPaths.isStrictDescendant("/NEST", path))
    check(!MountPaths.isStrictDescendant("/NESTED", "/NESTED"))
    check(!MountPaths.isStrictDescendant("/NESTED", "/NESTED/../other"))
    println("PASS: mount namespace isolation, malformed paths, root handling, length limits, descendant boundaries")
}
