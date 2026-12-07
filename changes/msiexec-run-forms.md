### Fixed

- **The release-binary gate reads msiexec's switches in any order, and programs launched through
  `Start-Process` or cmd's `start`.** A fetched and extracted package installed with
  `msiexec /qn /i <f>`, `/quiet /i`, `/package <f>` or `/fa <f>`, or launched with
  `Start-Process msiexec -ArgumentList '/i <f>'`, `start msiexec /i <f>` or
  `Start-Process powershell -ArgumentList '-File <f>'`, passed the fetch-then-run chain that
  `msiexec /i <f>` is refused in. The rule is unchanged: only a fetched file is refused, so
  `msiexec /x {product-code}` and `Start-Process notepad` stay allowed. Found by a kit-research note
  measuring kit against a silent msiexec install of a fetched file seen in a public threat report.
