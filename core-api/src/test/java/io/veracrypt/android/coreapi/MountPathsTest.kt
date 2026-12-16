package io.veracrypt.android.coreapi

import org.junit.Assert.*
import org.junit.Test

class MountPathsTest {
    private val first = "mount-a"
    private val second = "mount-b"
    private val path = "/NESTED/hello-long-😀.txt"

    @Test
    fun idsAreBoundToOneMountAndLegacyIdsAreRejected() {
        val id = MountPaths.documentId(first, path)
        assertEquals(path, MountPaths.resolveDocumentId(first, id))
        assertNull(MountPaths.resolveDocumentId(second, id))
        assertNull(MountPaths.resolveDocumentId(first, path))
        assertNotEquals(id, MountPaths.documentId(second, path))
        assertEquals("/", MountPaths.resolveDocumentId(first, MountPaths.documentId(first, "/")))
    }

    @Test
    fun malformedPathsCannotBeResolved() {
        for (invalid in listOf(
            "", "abc", "//foo", "/foo/", "/foo/../bar", "/foo/./bar",
            "/foo//bar", "/foo\u0000bar", "/" + "x".repeat(4096)
        )) {
            assertFalse(MountPaths.isCanonical(invalid))
            assertNull(MountPaths.resolveDocumentId(first, "$first:$invalid"))
        }
        assertFalse(MountPaths.isCanonical("/", allowRoot = false))
        assertTrue(MountPaths.isCanonical("/" + "x".repeat(4095)))
        assertTrue(MountPaths.isCanonical("/a:b%20.txt"))
    }

    @Test
    fun ancestryRespectsDirectoryBoundaries() {
        assertTrue(MountPaths.isStrictDescendant("/", path))
        assertTrue(MountPaths.isStrictDescendant("/NESTED", path))
        assertFalse(MountPaths.isStrictDescendant("/NEST", path))
        assertFalse(MountPaths.isStrictDescendant("/NESTED", "/NESTED"))
        assertFalse(MountPaths.isStrictDescendant("/NESTED", "/NESTED/../other"))
    }
}
