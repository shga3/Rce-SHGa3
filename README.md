# Path Traversal → Arbitrary File Write → Remote Code Execution

## Vulnerability Description

**Discovered by:** shga3

Neptune RAT accepts a network command `downloadedfile` that receives two attacker-controlled parameters:

- `A(2)` → filename
- `A(3)` → target directory

Both values are taken directly from the incoming packet without any sanitization or validation.

No call to `Path.GetFileName()`, no path canonicalization, and no check against directory traversal sequences (`../`).

### Impact

An unauthenticated attacker who can reach the listening port of Neptune RAT can:

1. Write arbitrary files to any location the process has write access to.
2. Drop an executable into the Windows Startup folder:
   `..\..\..\..\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.exe`
3. Overwrite critical DLLs in the application directory (DLL hijacking).
4. Achieve Remote Code Execution under the privileges of the user running Neptune RAT.

### Root Cause

```csharp
string fullPath = Path.Combine(A[3], A[2]);
File.WriteAllBytes(fullPath, fileContent);
