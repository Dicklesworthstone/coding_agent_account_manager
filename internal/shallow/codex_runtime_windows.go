package shallow

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func unlinkCodexRuntimeLink(dir *os.File, name string) error {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory: windows.Handle(dir.Fd()),
		ObjectName:    objectName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	// Open the link itself relative to the inspected parent. Deny concurrent
	// writes and renames while checking its tag and marking it for deletion.
	var link windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&link, windows.DELETE|windows.FILE_READ_ATTRIBUTES, &attrs, &status,
		nil, 0, windows.FILE_SHARE_READ, windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	runtime.KeepAlive(dir)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(link)

	// FILE_ATTRIBUTE_TAG_INFO identifies a symlink even when its target has
	// disappeared. A raced private directory has no symlink tag.
	var info struct{ FileAttributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(link, windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 || info.ReparseTag != windows.IO_REPARSE_TAG_SYMLINK {
		return fmt.Errorf("%s is not a symbolic link", name)
	}
	deleteFile := byte(1) // FILE_DISPOSITION_INFO.DeleteFile
	return windows.SetFileInformationByHandle(link, windows.FileDispositionInfo, &deleteFile, 1)
}
