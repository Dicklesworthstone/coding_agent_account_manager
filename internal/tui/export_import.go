package tui

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/bundle"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/config"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/health"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/project"
	tea "github.com/charmbracelet/bubbletea"
)

// Export/Import messages

// exportCompleteMsg indicates an export operation completed successfully.
type exportCompleteMsg struct {
	path      string
	size      int64
	encrypted bool
}

type bundleExportSession struct{ password []byte }

func (s *bundleExportSession) String() string   { return "<bundle export>" }
func (s *bundleExportSession) GoString() string { return s.String() }
func (s *bundleExportSession) close() {
	if s != nil {
		clear(s.password)
		s.password = nil
	}
}

// exportErrorMsg indicates an export operation failed.
type exportErrorMsg struct {
	err error
}

// importPreviewMsg contains the preview of what will be imported.
type importPreviewMsg struct {
	result  *bundle.ImportResult
	session *bundleImportSession
}

// A preview and confirmation use the same privately captured archive. Secrets
// remain in this operation only and never enter status or diagnostic output.
type bundleImportSession struct {
	path     string
	snapshot string
	password []byte
}

func (s *bundleImportSession) String() string   { return "<bundle import>" }
func (s *bundleImportSession) GoString() string { return s.String() }

func (s *bundleImportSession) close() {
	if s == nil {
		return
	}
	clear(s.password)
	s.password = nil
	if s.snapshot != "" {
		_ = os.RemoveAll(filepath.Dir(s.snapshot))
		s.snapshot = ""
	}
}

// capture binds confirmation to the archive that was actually previewed, even
// if the original filename or encryption sidecar is replaced afterwards.
func (s *bundleImportSession) capture() error {
	encrypted, err := bundle.IsEncrypted(s.path)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "caam-tui-import-*")
	if err != nil {
		return err
	}
	name := "bundle.zip"
	if encrypted {
		name = "bundle.enc.zip"
	}
	s.snapshot = filepath.Join(dir, name)
	copyFile := func(src, dst string) error {
		info, err := os.Stat(src)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("bundle source must be a readable regular file: %s", src)
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		opened, err := in.Stat()
		if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
			return fmt.Errorf("bundle source changed while opening: %s", src)
		}
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	if err := copyFile(s.path, s.snapshot); err != nil {
		return err
	}
	if encrypted {
		return copyFile(s.path+".meta", s.snapshot+".meta")
	}
	return nil
}

// importCompleteMsg indicates an import operation completed successfully.
type importCompleteMsg struct {
	result *bundle.ImportResult
}

// importErrorMsg indicates an import operation failed.
type importErrorMsg struct {
	err error
}

// handleExportVault initiates the export flow with a confirmation dialog.
func (m Model) handleExportVault() (tea.Model, tea.Cmd) {
	// Count total profiles
	totalProfiles := 0
	for _, profiles := range m.profiles {
		totalProfiles += len(profiles)
	}

	if totalProfiles == 0 {
		m.statusMsg = "No profiles to export"
		return m, nil
	}
	if m.usagePanel != nil && m.usagePanel.Visible() {
		m.usagePanel.Toggle()
	}

	// Create confirmation dialog
	m.confirmDialog = NewConfirmDialog(
		"Export Vault",
		fmt.Sprintf("Export all %d profiles to a zip bundle?", totalProfiles),
	)
	m.confirmDialog.SetStyles(m.styles)
	m.confirmDialog.SetLabels("Export", "Cancel")
	m.confirmDialog.SetWidth(m.dialogWidth(50))
	m.state = stateExportConfirm
	m.statusMsg = ""
	return m, nil
}

// handleExportConfirmKeys handles key input for the export confirmation dialog.
func (m Model) handleExportConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.confirmDialog == nil {
		m.state = stateList
		return m, nil
	}

	// Update the dialog with the key press
	var cmd tea.Cmd
	m.confirmDialog, cmd = m.confirmDialog.Update(msg)

	// Check dialog result
	switch m.confirmDialog.Result() {
	case DialogResultSubmit:
		if m.confirmDialog.Confirmed() {
			m.confirmDialog = nil
			m.bundleExport = &bundleExportSession{}
			return m.showExportPassword(false)
		}
		// User selected "No" - cancel export
		m.confirmDialog = nil
		m.state = stateList
		m.statusMsg = "Export cancelled"
		return m, nil

	case DialogResultCancel:
		m.confirmDialog = nil
		m.state = stateList
		m.statusMsg = "Export cancelled"
		return m, nil
	}

	return m, cmd
}

func (m Model) showExportPassword(repeat bool) (tea.Model, tea.Cmd) {
	prompt := "Enter an encryption passphrase:"
	m.state = stateExportPassword
	if repeat {
		prompt = "Enter the same passphrase again:"
		m.state = stateExportPasswordConfirm
	}
	dialog := NewTextInputDialog("Encrypt Export", prompt)
	dialog.SetStyles(m.styles)
	dialog.SetSecret()
	dialog.SetWidth(m.dialogWidth(60))
	if repeat {
		session := m.bundleExport
		dialog.SetValidation(func(value string) string {
			if value != string(session.password) {
				return "Passphrases do not match"
			}
			return ""
		})
	} else {
		dialog.SetHint("Leave empty to choose an unencrypted ZIP.")
	}
	m.backupDialog = dialog
	m.statusMsg = ""
	return m, nil
}

func (m Model) cancelBundleExport() (tea.Model, tea.Cmd) {
	if m.backupDialog != nil {
		m.backupDialog.SetValue("")
	}
	m.backupDialog = nil
	m.confirmDialog = nil
	m.bundleExport.close()
	m.bundleExport = nil
	m.state = stateList
	m.statusMsg = "Export cancelled"
	return m, nil
}

func (m Model) startBundleExport() (tea.Model, tea.Cmd) {
	session := m.bundleExport
	m.bundleExport = nil
	m.state = stateBundleBusy
	m.statusMsg = ""
	spinnerCmd := m.setActivitySpinner("Exporting vault...")
	return m, tea.Batch(spinnerCmd, m.executeExport(session))
}

func (m Model) handleExportPasswordKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.backupDialog == nil || m.bundleExport == nil {
		return m.cancelBundleExport()
	}
	var cmd tea.Cmd
	m.backupDialog, cmd = m.backupDialog.Update(msg)
	switch m.backupDialog.Result() {
	case DialogResultCancel:
		return m.cancelBundleExport()
	case DialogResultSubmit:
		if m.state == stateExportPasswordConfirm {
			m.backupDialog.SetValue("")
			m.backupDialog = nil
			return m.startBundleExport()
		}
		m.bundleExport.password = []byte(m.backupDialog.Value())
		m.backupDialog.SetValue("")
		m.backupDialog = nil
		if len(m.bundleExport.password) > 0 {
			return m.showExportPassword(true)
		}
		m.confirmDialog = NewConfirmDialog("Export Without Encryption", "This ZIP contains sign-in credentials. Export without a passphrase?")
		m.confirmDialog.SetStyles(m.styles)
		m.confirmDialog.SetLabels("Export ZIP", "Cancel")
		m.confirmDialog.SetWidth(m.dialogWidth(60))
		m.state = stateExportPlainConfirm
	}
	return m, cmd
}

func (m Model) handleExportPlainConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.confirmDialog == nil || m.bundleExport == nil {
		return m.cancelBundleExport()
	}
	var cmd tea.Cmd
	m.confirmDialog, cmd = m.confirmDialog.Update(msg)
	switch m.confirmDialog.Result() {
	case DialogResultCancel:
		return m.cancelBundleExport()
	case DialogResultSubmit:
		if !m.confirmDialog.Confirmed() {
			return m.cancelBundleExport()
		}
		m.confirmDialog = nil
		return m.startBundleExport()
	}
	return m, cmd
}

// executeExport performs the actual bundle export operation.
func (m Model) executeExport(session *bundleExportSession) tea.Cmd {
	return func() tea.Msg {
		defer session.close()
		// Build export options with defaults
		opts := bundle.DefaultExportOptions()
		opts.Encrypt = len(session.password) > 0
		opts.Password = string(session.password)

		// Set output directory to current working directory
		outputDir, err := os.Getwd()
		if err != nil {
			return exportErrorMsg{err: fmt.Errorf("get current directory: %w", err)}
		}
		opts.OutputDir = outputDir
		opts.VerboseFilename = true // Use descriptive filename with timestamp

		// Include all optional content
		opts.IncludeConfig = true
		opts.IncludeProjects = true
		opts.IncludeHealth = true
		opts.IncludeDatabase = false // Skip database by default (can be large)
		opts.IncludeSyncConfig = true

		// Build exporter with paths
		vaultPath := m.vaultPath
		dataPath := filepath.Dir(vaultPath)
		exporter := &bundle.VaultExporter{
			VaultPath:    vaultPath,
			DataPath:     dataPath,
			ConfigPath:   config.ConfigPath(),
			ProjectsPath: project.DefaultPath(),
			HealthPath:   health.DefaultHealthPath(),
		}

		// Perform export
		result, err := exporter.Export(opts)
		if err != nil {
			return exportErrorMsg{err: err}
		}

		return exportCompleteMsg{
			path:      result.OutputPath,
			size:      result.CompressedSize,
			encrypted: result.Encrypted,
		}
	}
}

// handleImportBundle initiates the import flow with a file path input dialog.
func (m Model) handleImportBundle() (tea.Model, tea.Cmd) {
	if m.usagePanel != nil && m.usagePanel.Visible() {
		m.usagePanel.Toggle()
	}
	m.bundleImport.close()
	m.bundleImport = nil
	// Create text input dialog for bundle path
	dialog := NewTextInputDialog(
		"Import Bundle",
		"Enter path to bundle (.zip or .enc.zip):",
	)
	dialog.SetStyles(m.styles)
	dialog.SetPlaceholder("~/backup.zip or /path/to/bundle.zip")
	dialog.SetWidth(m.dialogWidth(60))
	m.backupDialog = dialog // Reuse backup dialog field
	m.state = stateImportPath
	m.statusMsg = ""
	return m, nil
}

// handleImportPathKeys handles key input for the import path dialog.
func (m Model) handleImportPathKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.backupDialog == nil {
		m.state = stateList
		return m, nil
	}

	// Update the dialog with the key press
	var cmd tea.Cmd
	m.backupDialog, cmd = m.backupDialog.Update(msg)

	// Check dialog result
	switch m.backupDialog.Result() {
	case DialogResultSubmit:
		bundlePath := m.backupDialog.Value()
		m.backupDialog = nil
		return m.validateAndPreviewImport(bundlePath)

	case DialogResultCancel:
		m.backupDialog = nil
		m.state = stateList
		m.statusMsg = "Import cancelled"
		return m, nil
	}

	return m, cmd
}

// validateAndPreviewImport validates the bundle path and loads a preview.
func (m Model) validateAndPreviewImport(bundlePath string) (tea.Model, tea.Cmd) {
	bundlePath = strings.TrimSpace(bundlePath)
	if bundlePath == "" {
		m.state = stateList
		m.statusMsg = "Bundle path cannot be empty"
		return m, nil
	}

	// Expand ~ to home directory
	if len(bundlePath) > 0 && bundlePath[0] == '~' {
		home, err := os.UserHomeDir()
		if err == nil {
			bundlePath = filepath.Join(home, bundlePath[1:])
		}
	}

	// Check if file exists
	if _, err := os.Stat(bundlePath); os.IsNotExist(err) {
		m.state = stateList
		m.statusMsg = fmt.Sprintf("File not found: %s", bundlePath)
		return m, nil
	}

	// Encryption metadata stays alongside the selected .enc.zip file.
	encrypted, err := bundle.IsEncrypted(bundlePath)
	if err != nil {
		m.state = stateList
		m.statusMsg = fmt.Sprintf("Cannot read bundle: %v", err)
		return m, nil
	}

	if encrypted {
		m.bundleImport = &bundleImportSession{path: bundlePath}
		dialog := NewTextInputDialog("Unlock Bundle", "Enter the bundle passphrase:")
		dialog.SetStyles(m.styles)
		dialog.SetSecret()
		dialog.SetHint("Keep the .enc.zip.meta file beside the bundle.")
		dialog.SetValidation(func(value string) string {
			if value == "" {
				return "Enter a passphrase"
			}
			return ""
		})
		dialog.SetWidth(m.dialogWidth(60))
		m.backupDialog = dialog
		m.state = stateImportPassword
		m.statusMsg = ""
		return m, nil
	}

	m.bundleImport = &bundleImportSession{path: bundlePath}
	return m.startImportPreview()
}

func (m Model) handleImportPasswordKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.backupDialog == nil || m.bundleImport == nil {
		m.bundleImport.close()
		m.bundleImport = nil
		m.backupDialog = nil
		m.state = stateList
		return m, nil
	}
	var cmd tea.Cmd
	m.backupDialog, cmd = m.backupDialog.Update(msg)
	switch m.backupDialog.Result() {
	case DialogResultSubmit:
		// Spaces are valid parts of an existing passphrase.
		m.bundleImport.password = []byte(m.backupDialog.Value())
		m.backupDialog.SetValue("")
		m.backupDialog = nil
		return m.startImportPreview()
	case DialogResultCancel:
		m.backupDialog.SetValue("")
		m.backupDialog = nil
		m.bundleImport.close()
		m.bundleImport = nil
		m.state = stateList
		m.statusMsg = "Import cancelled"
	}
	return m, cmd
}

func (m Model) startImportPreview() (tea.Model, tea.Cmd) {
	m.statusMsg = ""
	m.state = stateBundleBusy
	spinnerCmd := m.setActivitySpinner("Loading bundle preview...")
	session := m.bundleImport
	// The command owns the session until its result is delivered.
	m.bundleImport = nil
	return m, tea.Batch(spinnerCmd, m.loadImportPreview(session))
}

// loadImportPreview loads a preview of what would be imported.
func (m Model) loadImportPreview(session *bundleImportSession) tea.Cmd {
	return func() tea.Msg {
		if err := session.capture(); err != nil {
			session.close()
			return importErrorMsg{err: err}
		}
		// Build import options with dry-run to get preview
		opts := bundle.DefaultImportOptions()
		opts.DryRun = true
		opts.Mode = bundle.ImportModeSmart
		opts.Password = string(session.password)

		// Set paths
		vaultPath := m.vaultPath
		dataPath := filepath.Dir(vaultPath)
		opts.VaultPath = vaultPath
		opts.ConfigPath = config.ConfigPath()
		opts.ProjectsPath = project.DefaultPath()
		opts.HealthPath = health.DefaultHealthPath()
		opts.DatabasePath = filepath.Join(dataPath, "caam.db")
		opts.SyncPath = filepath.Join(dataPath, "sync")

		// Create importer and get preview
		importer := &bundle.VaultImporter{
			BundlePath: session.snapshot,
		}

		result, err := importer.Import(opts)
		if err != nil {
			session.close()
			return importErrorMsg{err: err}
		}

		return importPreviewMsg{result: result, session: session}
	}
}

// handleImportConfirmKeys handles key input for the import confirmation dialog.
func (m Model) handleImportConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.confirmDialog == nil {
		m.bundleImport.close()
		m.bundleImport = nil
		m.state = stateList
		return m, nil
	}

	// Update the dialog with the key press
	var cmd tea.Cmd
	m.confirmDialog, cmd = m.confirmDialog.Update(msg)

	// Check dialog result
	switch m.confirmDialog.Result() {
	case DialogResultSubmit:
		if m.confirmDialog.Confirmed() && m.bundleImport != nil {
			session := m.bundleImport
			m.confirmDialog = nil
			m.bundleImport = nil
			m.state = stateBundleBusy
			m.statusMsg = ""
			spinnerCmd := m.setActivitySpinner("Importing bundle...")
			return m, tea.Batch(spinnerCmd, m.executeImport(session))
		}
		// User selected "No" - cancel import
		m.confirmDialog = nil
		m.bundleImport.close()
		m.bundleImport = nil
		m.state = stateList
		m.statusMsg = "Import cancelled"
		return m, nil

	case DialogResultCancel:
		m.confirmDialog = nil
		m.bundleImport.close()
		m.bundleImport = nil
		m.state = stateList
		m.statusMsg = "Import cancelled"
		return m, nil
	}

	return m, cmd
}

// executeImport performs the actual bundle import operation.
func (m Model) executeImport(session *bundleImportSession) tea.Cmd {
	return func() tea.Msg {
		defer session.close()
		// Build import options
		opts := bundle.DefaultImportOptions()
		opts.Mode = bundle.ImportModeSmart
		opts.Force = true // Don't prompt for confirmation (we already did)
		opts.Password = string(session.password)

		// Set paths
		vaultPath := m.vaultPath
		dataPath := filepath.Dir(vaultPath)
		opts.VaultPath = vaultPath
		opts.ConfigPath = config.ConfigPath()
		opts.ProjectsPath = project.DefaultPath()
		opts.HealthPath = health.DefaultHealthPath()
		opts.DatabasePath = filepath.Join(dataPath, "caam.db")
		opts.SyncPath = filepath.Join(dataPath, "sync")

		// Create importer and execute
		importer := &bundle.VaultImporter{
			BundlePath: session.snapshot,
		}

		result, err := importer.Import(opts)
		if err != nil {
			return importErrorMsg{err: err}
		}

		return importCompleteMsg{result: result}
	}
}

// handleExportComplete processes the export completion message.
func (m Model) handleExportComplete(msg exportCompleteMsg) (tea.Model, tea.Cmd) {
	m.clearActivitySpinner()
	m.state = stateList
	if m.bundleQuit {
		return m, tea.Quit
	}
	m.statusMsg = fmt.Sprintf("Exported to: %s (%s)", msg.path, bundle.FormatSize(msg.size))
	if msg.encrypted {
		m.statusMsg += "; keep its .meta file with the bundle"
	}
	return m, nil
}

// handleExportError processes the export error message.
func (m Model) handleExportError(msg exportErrorMsg) (tea.Model, tea.Cmd) {
	m.clearActivitySpinner()
	m.state = stateList
	m.statusMsg = fmt.Sprintf("Export failed: %v", msg.err)
	if m.bundleQuit {
		return m, tea.Quit
	}
	return m, nil
}

// handleImportPreview processes the import preview message and shows confirmation.
func (m Model) handleImportPreview(msg importPreviewMsg) (tea.Model, tea.Cmd) {
	m.clearActivitySpinner()
	if m.bundleQuit {
		msg.session.close()
		m.state = stateList
		return m, tea.Quit
	}
	m.bundleImport = msg.session

	// Build preview message
	previewText := fmt.Sprintf(
		"Import Preview:\n  Add: %d new profiles\n  Update: %d profiles\n  Skip: %d profiles\n\nProceed with import?",
		msg.result.NewProfiles,
		msg.result.UpdatedProfiles,
		msg.result.SkippedProfiles,
	)

	// Show confirmation dialog with preview
	m.confirmDialog = NewConfirmDialog("Import Bundle", previewText)
	m.confirmDialog.SetStyles(m.styles)
	m.confirmDialog.SetLabels("Import", "Cancel")
	m.confirmDialog.SetWidth(m.dialogWidth(55))
	m.state = stateImportConfirm
	m.statusMsg = ""
	return m, nil
}

// handleImportComplete processes the import completion message.
func (m Model) handleImportComplete(msg importCompleteMsg) (tea.Model, tea.Cmd) {
	m.clearActivitySpinner()
	m.state = stateList
	if m.bundleQuit {
		return m, tea.Quit
	}
	r := msg.result
	m.statusMsg = fmt.Sprintf("Import complete: %d added, %d updated, %d skipped",
		r.NewProfiles, r.UpdatedProfiles, r.SkippedProfiles)

	// Reload profiles to show the imported ones
	return m, m.loadProfiles
}

// handleImportError processes the import error message.
func (m Model) handleImportError(msg importErrorMsg) (tea.Model, tea.Cmd) {
	m.clearActivitySpinner()
	m.bundleImport.close()
	m.bundleImport = nil
	m.state = stateList
	m.statusMsg = fmt.Sprintf("Import failed: %v", msg.err)
	if m.bundleQuit {
		return m, tea.Quit
	}
	return m, nil
}
