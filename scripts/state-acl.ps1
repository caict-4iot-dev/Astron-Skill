param(
  [ValidateSet('create', 'check')][string]$Action,
  [string]$Path,
  [switch]$SourceFile
)

$ErrorActionPreference = 'Stop'
try {
  $current = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $allowed = @($current.Value, 'S-1-5-18', 'S-1-5-32-544')
  $parent = [System.IO.DirectoryInfo]::new([System.IO.Path]::GetDirectoryName($Path))
  while ($null -ne $parent) {
    if ($parent.Exists -and ($parent.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'link' }
    $parent = $parent.Parent
  }
  if ($Action -eq 'create' -and -not [System.IO.Directory]::Exists($Path) -and -not [System.IO.File]::Exists($Path)) {
    if (-not [System.IO.Directory]::Exists([System.IO.Path]::GetDirectoryName($Path))) { throw 'parent' }
    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($current)
    $security.SetAccessRuleProtection($true, $false)
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
      $current,
      [System.Security.AccessControl.FileSystemRights]::FullControl,
      ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
      [System.Security.AccessControl.PropagationFlags]::None,
      [System.Security.AccessControl.AccessControlType]::Allow
    )
    $security.AddAccessRule($rule)
    [void][System.IO.Directory]::CreateDirectory($Path, $security)
  }
  $attributes = [System.IO.File]::GetAttributes($Path)
  if ($attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'link' }
  $isDirectory = $attributes -band [System.IO.FileAttributes]::Directory
  if ($Action -eq 'create' -and -not $isDirectory) {
    $security = [System.IO.File]::GetAccessControl($Path)
    $security.SetOwner($current)
    $security.SetAccessRuleProtection($true, $false)
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
      $current,
      [System.Security.AccessControl.FileSystemRights]::FullControl,
      [System.Security.AccessControl.AccessControlType]::Allow
    )
    $security.ResetAccessRule($rule)
    [System.IO.File]::SetAccessControl($Path, $security)
  }
  $acl = if ($isDirectory) { [System.IO.Directory]::GetAccessControl($Path) } else { [System.IO.File]::GetAccessControl($Path) }
  if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $current.Value) { throw 'owner' }
  if ($isDirectory -and -not $acl.AreAccessRulesProtected) { throw 'inheritance' }
  $fullControl = $false
  foreach ($entry in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
    if ($entry.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) {
      if ($entry.IdentityReference.Value -notin $allowed) {
        if (-not $SourceFile -or $isDirectory -or (($entry.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Write) -ne 0) -or (($entry.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Delete) -ne 0)) { throw 'principal' }
      }
      if ($entry.IdentityReference.Value -eq $current.Value -and
          -not ($entry.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -and
          ($entry.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -eq [System.Security.AccessControl.FileSystemRights]::FullControl) {
        $fullControl = $true
      }
    }
  }
  if (-not $fullControl) { throw 'rights' }
  exit 0
} catch {
  [Console]::Error.WriteLine('Local state access control check failed.')
  exit 1
}
