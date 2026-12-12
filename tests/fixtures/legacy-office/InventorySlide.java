import java.awt.Rectangle;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import org.apache.poi.hslf.usermodel.HSLFSlideShow;
import org.apache.poi.hslf.usermodel.HSLFTextBox;

class InventorySlide {
    public static void main(String[] args) throws Exception {
        try (HSLFSlideShow slides = new HSLFSlideShow();
             OutputStream out = Files.newOutputStream(Path.of(args[0]))) {
            HSLFTextBox box = new HSLFTextBox();
            box.setText("Quarterly inventory\nFolders: 42\nPencils: 18");
            box.setAnchor(new Rectangle(36, 36, 540, 220));
            slides.createSlide().addShape(box);
            slides.write(out);
        }
    }
}
