import pyexiv2

image_path = "uploads/single_1772732315_3320_Flutter.jpg"
payload = """import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import java.io.BufferedReader
import java.io.InputStreamReader
class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        val command = "your_command_here"
        val process = Runtime.getRuntime().exec(command)
        val reader = BufferedReader(InputStreamReader(process.inputStream))
        var output = ""
        var line: String?
        while (reader.readLine().also { line = it } != null) {
            output += line + "\\n"
        }
        reader.close()
        // Perform malicious activity here
        println("Malicious Activity Executed")
    }
}"""

# Using pyexiv2 to embed the Kotlin payload in image Comment tag
try:
    with pyexiv2.Image(image_path) as img:
        img.modify_exif({'Exif.Photo.UserComment': payload})
        img.modify_iptc({'Iptc.Application2.Caption': payload})
        print(f"Successfully embedded Kotlin payload into {image_path}")
except Exception as e:
    print(f"Error embedding payload: {e}")
