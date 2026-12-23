package io.veracrypt.android

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import androidx.exifinterface.media.ExifInterface
import java.io.ByteArrayInputStream

internal object ImagePreview {
    fun decode(bytes: ByteArray, expectedMime: String, edge: Int = 2048): Bitmap {
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
        require(options.outMimeType == expectedMime)
        options.inSampleSize = PreviewData.sampleSize(options.outWidth, options.outHeight)
        require(edge in 128..2048)
        while (maxOf(options.outWidth, options.outHeight) > edge * options.inSampleSize) {
            options.inSampleSize *= 2
        }
        options.inJustDecodeBounds = false
        options.inPreferredConfig = Bitmap.Config.ARGB_8888
        val transform = if (expectedMime == "image/jpeg") orientation(bytes) else null
        val image = requireNotNull(BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options))
        if (image.width > edge || image.height > edge) {
            image.recycle()
            throw IllegalArgumentException("Invalid sampled dimensions")
        }
        if (transform == null) return image
        val rotated = Bitmap.createBitmap(image, 0, 0, image.width, image.height, transform, true)
        if (rotated !== image) image.recycle()
        return rotated
    }

    private fun orientation(bytes: ByteArray): Matrix? {
        val exif = ExifInterface(ByteArrayInputStream(bytes))
        val matrix = Matrix()
        when (exif.getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)) {
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.setScale(-1f, 1f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.setRotate(180f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.setScale(1f, -1f)
            ExifInterface.ORIENTATION_TRANSPOSE -> { matrix.setScale(-1f, 1f); matrix.postRotate(270f) }
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.setRotate(90f)
            ExifInterface.ORIENTATION_TRANSVERSE -> { matrix.setScale(-1f, 1f); matrix.postRotate(90f) }
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.setRotate(270f)
            else -> return null
        }
        return matrix
    }
}
