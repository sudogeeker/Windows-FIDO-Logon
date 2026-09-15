# Logo assets

`key.svg` is the source of truth. Keep its paths and colors. Render with a
transparent background, except for the LogonUI sign-in option, which uses white.

| Asset | Consumers |
| --- | --- |
| `key.ico` | Manager executable, title bar, taskbar and Alt+Tab; MSI installed-app entry and Start menu shortcut |
| `key.png` | 1024×1024 transparent export for reuse |
| `../CredentialProvider/tileimage.bmp` | White-backed LogonUI sign-in option, plus credential UI tests |
| `../CredentialProviderFilter/tileimage.bmp` | Legacy asset, currently not embedded by the Filter |

The ICO contains individually rendered 32-bit frames at 16, 20, 24, 28, 32, 40,
48, 56, 60, 64, 72, 80, 96, 128, 160, 192 and 256 pixels. Each frame has an alpha
channel and a matching transparency mask. Manager loads separate small and large
icons at the current monitor's DPI and reloads them on `WM_DPICHANGED`.

The 72×72 sign-in option is rendered directly from the SVG, supersampled for
smooth edges, composited onto white, and stored as a 24-bit opaque BMP. It loads
as a DIB section at its native size without runtime resizing. This is the only
white-backed logo; the unused legacy Filter BMP retains its 32-bit BGRA alpha.
Windows owns the account portrait; this bitmap only identifies the
sign-in method. See [LoadImage](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-loadimagew)
and [credential field descriptors](https://learn.microsoft.com/en-us/windows/win32/api/credentialprovider/ns-credentialprovider-credential_provider_field_descriptor).

## Regenerate

From the repository root (Python 3.10+):

```powershell
python -m venv .local-tools/icon-renderer
.local-tools/icon-renderer/Scripts/python.exe -m pip install -r assets/requirements.txt
.local-tools/icon-renderer/Scripts/python.exe assets/generate_key_icon.py
```

The renderer uses [resvg-py](https://github.com/baseplate-admin/resvg-py), which
ships Windows wheels without requiring a separate Cairo DLL. Rendering occurs
only during asset generation; installed components have no Python dependency.
Commit the generated ICO, PNG and both BMPs together. Rebuild the Manager,
Credential Provider and MSI to include the updated resources.

## Verify

`CredentialUiTests` checks bitmap ownership, size, 24-bit pixels and the white
background after the real resource loader.
`ManagerUiTests` checks both window icon sizes at 100–400% DPI with the same ICO
resource as Manager. Also inspect Explorer, the Start menu shortcut, installed
apps, taskbar, Alt+Tab, title bar, and LogonUI sign-in options on light/dark
backgrounds and across monitors. Windows may cache icons from older installed
versions; distinguish that cache from the freshly built files.
