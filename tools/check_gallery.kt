import io.veracrypt.android.PreviewData
import io.veracrypt.android.corenative.ContainerSessionManager
import io.veracrypt.android.corenative.SessionOpenResult
import java.io.ByteArrayInputStream
import javax.imageio.ImageIO

/** Linux smoke test. The shell opens the public gallery fixture on standard input. */
fun main() {
    val password = "test".toByteArray()
    val result = try {
        ContainerSessionManager.open(0, password)
    } finally {
        password.fill(0)
    }
    check(result is SessionOpenResult.Success) { "Fixture open failed: $result" }
    val session = result.session
    ContainerSessionManager.activate(session)
    try {
        val root = checkNotNull(session.list("/")).single()
        check(root.isDirectory && root.path == "/NESTED")
        val entries = checkNotNull(session.list(root.path))
        check(entries.map { it.name }.sorted() == listOf("Blue.PNG", "Red.png", "Wrong.jpg"))
        for (entry in entries) {
            check(PreviewData.mime(entry) != null)
            val image = PreviewData.decode(entry.sizeBytes, { session.isOpen },
                { offset, count -> session.read(entry.path, offset, count) },
                { data -> ImageIO.read(ByteArrayInputStream(data)) })
            if (entry.name == "Wrong.jpg") {
                check(image == null)
            } else {
                check(image != null && image.width == 1 && image.height == 1)
                val color = if (entry.name == "Blue.PNG") 0xff0000ff else 0xffff0000
                check(image.getRGB(0, 0) == color.toInt())
            }
        }
    } finally {
        ContainerSessionManager.unmount(session)
    }
    check(!session.isOpen && ContainerSessionManager.currentOrNull() == null)
    println("PASS gallery session, JNI reads, PNG colors, invalid image and lock")
}
