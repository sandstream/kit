### Fixed

- **`kit guard` splits `PATH` and `KIT_GUARD_RC` on the platform's delimiter instead of `:`.** On Windows, `:` sits inside every drive letter, so `C:\Windows;C:\kit\shims` split into `C`, `\Windows;C` and `\kit\shims`, and the "PATH active in this shell" and "shim wins command resolution" answers could never be right. `kit guard install` and `status` still refuse on native Windows, so no Windows user saw a wrong answer; this removes the latent bug before that changes. POSIX behaviour is unchanged. Found by kit-research `all-code-is-slop-inverse-pyramid-vs-kit`.
