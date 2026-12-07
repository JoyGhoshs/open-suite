package opensuite.ui;

import opensuite.core.SuiteContext;
import opensuite.core.TriageSummary;

import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
import java.awt.Component;
import java.io.File;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;

final class TriageExport {
    private TriageExport() {}

    static void show(Component parent, SuiteContext ctx) {
        if (ctx.restoring()) {
            JOptionPane.showMessageDialog(parent, "Wait for the project to finish opening before exporting.");
            return;
        }
        TriageSummary summary = TriageSummary.fromIssues(ctx.issues());
        FileChooser chooser = new FileChooser();
        chooser.setDialogTitle("Export finding counts only");
        chooser.setSelectedFile(new File("triage-summary.json"));
        if (chooser.showSaveDialog(parent) != JFileChooser.APPROVE_OPTION) return;
        try {
            Files.writeString(chooser.getSelectedFile().toPath(), summary.json() + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (FileAlreadyExistsException e) {
            JOptionPane.showMessageDialog(parent, "Choose a new filename. Existing files are not overwritten.",
                    "Triage export", JOptionPane.WARNING_MESSAGE);
        } catch (IOException e) {
            JOptionPane.showMessageDialog(parent, "Could not save the triage summary.",
                    "Triage export", JOptionPane.ERROR_MESSAGE);
        }
    }
}
