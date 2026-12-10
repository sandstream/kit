$ErrorActionPreference = 'Stop'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$full = [System.Security.AccessControl.FileSystemRights]::FullControl
$inherit = ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)
$none = [System.Security.AccessControl.PropagationFlags]::None
$allow = [System.Security.AccessControl.AccessControlType]::Allow

function InvokeKitPrivateAcl([string]$targetPath, [string]$targetKind, [bool]$shouldRepair) {
  if ($shouldRepair) {
    if ($targetKind -eq 'dir') {
      $acl = [System.Security.AccessControl.DirectorySecurity]::new()
      $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid, $full, $inherit, $none, $allow)
    } else {
      $acl = [System.Security.AccessControl.FileSecurity]::new()
      $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid, $full, $allow)
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($sid)
    [void]$acl.AddAccessRule($rule)
    if ($targetKind -eq 'dir') {
      [System.IO.Directory]::SetAccessControl($targetPath, $acl)
    } else {
      [System.IO.File]::SetAccessControl($targetPath, $acl)
    }
  }
  if ($targetKind -eq 'dir') {
    $acl = [System.IO.Directory]::GetAccessControl($targetPath)
  } else {
    $acl = [System.IO.File]::GetAccessControl($targetPath)
  }
  $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  $entries = @($acl.Access)
  $valid = $acl.AreAccessRulesProtected -and $owner -eq $sid.Value -and $entries.Count -eq 1
  if ($valid) {
    $entry = $entries[0]
    $entrySid = $entry.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    $valid = -not $entry.IsInherited -and
      $entrySid -eq $sid.Value -and
      $entry.AccessControlType -eq $allow -and
      (($entry.FileSystemRights -band $full) -eq $full)
  }
  return $valid
}

# A .NET call needs no command lookup. A cmdlet here makes PowerShell search every
# installed module when its module cache is unavailable, which can exceed the caller's timeout.
if ($env:KIT_PRIVATE_ACL_SERVER -eq '1') {
  if ($env:SystemRoot) { [System.IO.Directory]::SetCurrentDirectory($env:SystemRoot) }
  while ($null -ne ($line = [Console]::In.ReadLine())) {
    if ($line.Length -eq 0) { continue }
    $parts = $line.Split("`t")
    $id = $parts[0]
    try {
      if ($parts.Length -ne 4) { throw 'Malformed ACL request' }
      $decodedPath = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($parts[3]))
      $ok = InvokeKitPrivateAcl $decodedPath $parts[1] ($parts[2] -eq '1')
      if ($ok) {
        [Console]::Out.WriteLine("$id`tPRIVATE")
      } else {
        [Console]::Out.WriteLine("$id`tNOT_PRIVATE")
      }
    } catch {
      $errBytes = [System.Text.Encoding]::UTF8.GetBytes($_.Exception.Message)
      $errB64 = [System.Convert]::ToBase64String($errBytes)
      [Console]::Out.WriteLine("$id`tERR`t$errB64")
    }
    [Console]::Out.Flush()
  }
  exit 0
}

$valid = InvokeKitPrivateAcl $env:KIT_PRIVATE_ACL_PATH $env:KIT_PRIVATE_ACL_KIND ($env:KIT_PRIVATE_ACL_REPAIR -eq '1')
if (-not $valid) { exit 3 }
[Console]::Out.WriteLine('PRIVATE')
