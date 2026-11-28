#!/usr/bin/env bash
# A SQL Server with EKM keys in Azure Key Vault, live: a stand for mssql-extension to measure backups encrypted by an
# ASYMMETRIC KEY that the "SQL Server Connector for Microsoft Azure Key Vault" holds in a vault (BACKUP ... WITH
# ENCRYPTION (ALGORITHM = AES_256, SERVER ASYMMETRIC KEY = ekm_rsa2048)). One resource group of its own:
#   - a Key Vault (RBAC, purge protection off, 7 days' retention) with two RSA keys created in it, non-exportable:
#     ekm-rsa2048 and ekm-rsa3072 (the Connector supports RSA 2048 and 3072 only); the signed-in user gets Key Vault
#     Crypto Officer, to call unwrapKey/decrypt for the measuring;
#   - an Entra app and its service principal for the Connector, with a 30-day client secret and Key Vault Crypto
#     Service Encryption User on the vault (get, wrapKey, unwrapKey);
#   - a storage account with a private container `backups`, and a 2-day container SAS for BACKUP TO URL;
#   - a Windows VM from the SQL Server 2022 Developer on Windows Server 2022 image, registered with the SQL IaaS Agent
#     extension (SQL authentication, TCP 1433), RDP and 1433 open only to the caller's egress IP; the Connector is
#     installed on it, EKM enabled, the credential made, and the two keys opened as ekm_rsa2048 and ekm_rsa3072.
#
#   scripts/dev/ekm_live.sh up      # create (idempotent: a rerun reuses what exists and re-pins the NSG to this IP)
#   scripts/dev/ekm_live.sh info    # the VM's address, the vault's keys, the container, the files - no secret
#   scripts/dev/ekm_live.sh down    # delete the group and the Entra app, purge the vault, remove the local files
#
# Environment: AZURE_SUBSCRIPTION (default: the az CLI's), TRESOR_LIVE_RG (tresor-server-ekm), TRESOR_LIVE_LOCATION
# (northeurope), TRESOR_EKM_SIZE (Standard_D4s_v4: this subscription has no DSv5 quota in northeurope), TRESOR_EKM_IMAGE (a URN; default: the latest
# MicrosoftSQLServer:sql2022-ws2022:sqldev-gen2, resolved at run time), TRESOR_EKM_CONNECTOR_URL (the Connector's
# MSI; default: the Download Center's current file, below).
#
# The secrets stay in ~/.tresor-live/ekm (0700; each file 0600): connector.env (tenant, client id, client secret),
# vm.env (the Windows administrator's and the SQL login's passwords), storage.env (the container URL and its SAS),
# backup_url_credential.sql (the CREATE CREDENTIAL for TO URL). Nothing here prints one: every az call that returns
# one is -o none or a --query that leaves it out.
#
# The group is tagged tresor-live=ekm, tresor-vault=<vault> and, once the app is made, tresor-ekm-app=<appId>; down
# deletes only a group so tagged, only the app its tag names, and purges only the vault its tag names.
#
# Cost (northeurope, pay as you go, 2026 list prices, approximate): the VM D4s_v4 with the Windows licence about
# $0.38/h (SQL Server Developer is free), its 127 GiB Premium SSD OS disk about $0.03/h, a Standard public IP $0.005/h;
# the vault, the keys and the storage are cents a day. About $0.42/h, $10/day: run down when the measuring is done.
set -euo pipefail
rg="${TRESOR_LIVE_RG:-tresor-server-ekm}"
location="${TRESOR_LIVE_LOCATION:-northeurope}"
size="${TRESOR_EKM_SIZE:-Standard_D4s_v4}"
# SQL Server Connector for Microsoft Azure Key Vault, Download Center id 45344
# (https://www.microsoft.com/en-us/download/details.aspx?id=45344; the Learn article links it as
# https://go.microsoft.com/fwlink/p/?LinkId=521700): version 15.0.2000.440, published 2026-03-17. The URL carries the
# version: when Microsoft publishes a new one this URL may stop resolving - then the VM step says so and how to go on.
connector_url="${TRESOR_EKM_CONNECTOR_URL:-https://download.microsoft.com/download/EC6D3410-3E16-4D18-8377-8CDEE7A49DB7/1033_15.0.2000.440_Jan_2026/SQLServerConnectorforMicrosoftAzureKeyVault.msi}"
if [ -n "${AZURE_SUBSCRIPTION:-}" ]; then az account set --subscription "$AZURE_SUBSCRIPTION"; fi
sub="$(az account show --query id -o tsv)"
s8="${sub:0:8}"
vault="tresor-ekm-$s8"   # 3-24 characters
storage="tresorekm$s8"   # 3-24 lowercase letters and digits
vm=tresor-ekm-sql
nsg=tresor-ekm-nsg
dns="tresor-ekm-$s8"     # <dns>.<location>.cloudapp.azure.com
admin_user=tresoradmin
sql_user=sqladmin
container=backups
keys=(ekm-rsa2048:2048 ekm-rsa3072:3072) # vault name:size; SQL Server's name is the vault's with '_' (ekm_rsa2048)
dir="$HOME/.tresor-live/ekm"
tag=ekm

say() { echo "ekm_live: $*"; }
die() {
	echo "ekm_live: $*" >&2
	exit 1
}

# own_group: the group exists and is this script's (its tag); else nothing is touched
own_group() {
	[ "$(az group show -n "$rg" --query 'tags."tresor-live"' -o tsv 2>/dev/null)" = "$tag" ]
}

# in_days N FORMAT: now + N days, UTC (BSD date on macOS, GNU date elsewhere)
in_days() {
	date -u -v+"$1"d +"$2" 2>/dev/null || date -u -d "+$1 days" +"$2"
}

# a password Windows and SQL Server accept (upper, lower, digit, symbol; 30 characters), no quote or shell character
gen_password() {
	echo "Tr$(openssl rand -hex 13)!9"
}

# write_secret FILE: stdin to a 0600 file in the 0700 directory
write_secret() {
	(umask 077 && cat >"$1")
	chmod 600 "$1"
}

up() {
	command -v openssl >/dev/null || die "openssl is needed (passwords)"
	if az group show -n "$rg" -o none 2>/dev/null; then
		own_group || die "$rg exists and is not this script's (no tag tresor-live=$tag): not touched"
	else
		say "resource group $rg in $location"
		az group create -n "$rg" -l "$location" --tags "tresor-live=$tag" "tresor-vault=$vault" -o none
	fi
	(umask 077 && mkdir -p "$dir")
	chmod 700 "$dir"
	me="$(az ad signed-in-user show --query id -o tsv)"
	tenant="$(az account show --query tenantId -o tsv)"

	# 1. the vault and its keys
	if ! az keyvault show -n "$vault" -g "$rg" -o none 2>/dev/null; then
		if az keyvault show-deleted -n "$vault" -o none 2>/dev/null; then
			say "key vault $vault was deleted, not purged: recovering it"
			az keyvault recover -n "$vault" -o none
		else
			say "key vault $vault (Standard, RBAC, purge protection off, 7 days' retention)"
			# purge protection stays off (the default; az refuses an explicit false), so down can purge
			az keyvault create -n "$vault" -g "$rg" -l "$location" --sku standard --enable-rbac-authorization true \
				--retention-days 7 -o none
		fi
	fi
	vault_id="$(az keyvault show -n "$vault" -g "$rg" --query id -o tsv)"
	role="Key Vault Crypto Officer"
	if [ -z "$(az role assignment list --assignee "$me" --role "$role" --scope "$vault_id" --query '[0].id' -o tsv)" ]; then
		az role assignment create --assignee-object-id "$me" --assignee-principal-type User \
			--role "$role" --scope "$vault_id" -o none ||
			die "$role could not be assigned - Owner or User Access Administrator is needed on $rg"
	fi
	ready=0
	for _ in $(seq 30); do
		if az keyvault key list --vault-name "$vault" -o none 2>/dev/null; then
			ready=1
			break
		fi
		sleep 10 # the role assignment takes a while to reach the vault
	done
	[ "$ready" = 1 ] || die "the vault still refuses the signed-in user after 5 minutes"
	for k in "${keys[@]}"; do
		name="${k%%:*}" bits="${k##*:}"
		if ! az keyvault key show --vault-name "$vault" -n "$name" -o none 2>/dev/null; then
			say "key $name (RSA $bits, made in the vault, not exportable)"
			# -o none: az would print the public JWK; software-protected (kty RSA), as the Connector supports
			az keyvault key create --vault-name "$vault" -n "$name" --kty RSA --size "$bits" \
				--ops wrapKey unwrapKey decrypt encrypt -o none
		fi
	done

	# 2. the Connector's identity: an Entra app, its service principal, a client secret, the vault role
	app="$(az group show -n "$rg" --query 'tags."tresor-ekm-app"' -o tsv)"
	if [ -n "$app" ] && ! az ad app show --id "$app" -o none 2>/dev/null; then
		say "the app $app the group's tag names is gone: making a new one"
		app=""
		rm -f "$dir/connector.env"
	fi
	if [ -z "$app" ]; then
		say "Entra app tresor-ekm-$rg (the Connector's service principal)"
		app="$(az ad app create --display-name "tresor-ekm-$rg" --sign-in-audience AzureADMyOrg --query appId -o tsv)"
		# recorded before anything else, so down finds it even when up fails after this
		az group update -n "$rg" --set "tags.tresor-ekm-app=$app" -o none
	fi
	sp="$(az ad sp show --id "$app" --query id -o tsv 2>/dev/null || true)"
	if [ -z "$sp" ]; then
		sp="$(az ad sp create --id "$app" --query id -o tsv)"
	fi
	if [ ! -s "$dir/connector.env" ]; then
		say "client secret, 30 days (to $dir/connector.env)"
		# reset replaces the app's secrets; --query password is captured, never printed
		secret="$(az ad app credential reset --id "$app" --display-name ekm-live \
			--end-date "$(in_days 30 %Y-%m-%d)" --query password -o tsv)"
		printf 'AZURE_TENANT_ID=%s\nEKM_CLIENT_ID=%s\nEKM_CLIENT_SECRET=%s\n' "$tenant" "$app" "$secret" |
			write_secret "$dir/connector.env"
		unset secret
	fi
	role="Key Vault Crypto Service Encryption User"
	if [ -z "$(az role assignment list --assignee "$sp" --role "$role" --scope "$vault_id" --query '[0].id' -o tsv)" ]; then
		say "$role on $vault for the app"
		ok=0
		for _ in $(seq 12); do # a new service principal takes a while to reach the role service
			if az role assignment create --assignee-object-id "$sp" --assignee-principal-type ServicePrincipal \
				--role "$role" --scope "$vault_id" -o none 2>/dev/null; then
				ok=1
				break
			fi
			sleep 10
		done
		[ "$ok" = 1 ] || die "$role could not be assigned to the app's service principal"
	fi

	# 3. the storage account, the container, the SAS, the TO URL credential
	if ! az storage account show -n "$storage" -g "$rg" -o none 2>/dev/null; then
		say "storage account $storage (Standard_LRS, no public blob access)"
		az storage account create -n "$storage" -g "$rg" -l "$location" --sku Standard_LRS --kind StorageV2 \
			--allow-blob-public-access false --min-tls-version TLS1_2 --https-only true -o none
	fi
	# the account key is captured, never printed; it signs the container's SAS
	account_key="$(az storage account keys list -n "$storage" -g "$rg" --query '[0].value' -o tsv)"
	az storage container create --account-name "$storage" --account-key "$account_key" -n "$container" \
		--public-access off -o none
	container_url="https://$storage.blob.core.windows.net/$container"
	if [ ! -s "$dir/storage.env" ]; then
		say "container SAS racwdl, 2 days (to $dir/storage.env, $dir/backup_url_credential.sql)"
		sas="$(az storage container generate-sas --account-name "$storage" --account-key "$account_key" \
			-n "$container" --permissions racwdl --expiry "$(in_days 2 %Y-%m-%dT%H:%MZ)" --https-only -o tsv)"
		sas="${sas#\?}"
		printf 'EKM_CONTAINER_URL=%s\nEKM_CONTAINER_SAS=%s\n' "$container_url" "$sas" | write_secret "$dir/storage.env"
		# BACKUP TO URL with a SAS: the credential is named by the container's URL, the SECRET is the SAS without '?'
		# (Learn: "SQL Server backup to URL for Azure Blob Storage", Shared access signature)
		printf "CREATE CREDENTIAL [%s]\n  WITH IDENTITY = 'SHARED ACCESS SIGNATURE',\n  SECRET = '%s';\n" \
			"$container_url" "$sas" | write_secret "$dir/backup_url_credential.sql"
		unset sas
	fi
	unset account_key

	# 4. the VM: SQL Server 2022 Developer on Windows Server 2022, the IaaS Agent extension, an NSG for this IP only
	if [ ! -s "$dir/vm.env" ]; then
		printf 'EKM_VM_ADMIN_USER=%s\nEKM_VM_ADMIN_PASSWORD=%s\nEKM_SQL_USER=%s\nEKM_SQL_PASSWORD=%s\n' \
			"$admin_user" "$(gen_password)" "$sql_user" "$(gen_password)" | write_secret "$dir/vm.env"
	fi
	myip="$(curl -fsS https://api.ipify.org)"
	[[ "$myip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "the egress IP could not be determined (api.ipify.org)"
	if ! az network nsg show -n "$nsg" -g "$rg" -o none 2>/dev/null; then
		az network nsg create -n "$nsg" -g "$rg" -l "$location" -o none
	fi
	say "NSG $nsg: 3389 and 1433 from $myip only"
	# create is a PUT: a rerun moves the rules to the current egress IP
	az network nsg rule create -g "$rg" --nsg-name "$nsg" -n allow-rdp-caller --priority 100 --direction Inbound \
		--access Allow --protocol Tcp --source-address-prefixes "$myip/32" --destination-port-ranges 3389 -o none
	az network nsg rule create -g "$rg" --nsg-name "$nsg" -n allow-sql-caller --priority 110 --direction Inbound \
		--access Allow --protocol Tcp --source-address-prefixes "$myip/32" --destination-port-ranges 1433 -o none
	if ! az vm show -n "$vm" -g "$rg" -o none 2>/dev/null; then
		image="${TRESOR_EKM_IMAGE:-}"
		if [ -z "$image" ]; then
			# the latest version, at run time (versions are 16.0.YYMMDD: a string sort orders them)
			image="$(az vm image list --publisher MicrosoftSQLServer --offer sql2022-ws2022 --sku sqldev-gen2 --all \
				-l "$location" --query 'sort_by([], &version)[-1].urn' -o tsv)"
			[ -n "$image" ] || die "no MicrosoftSQLServer:sql2022-ws2022:sqldev-gen2 image in $location (TRESOR_EKM_IMAGE sets one)"
		fi
		say "VM $vm ($size, $image)"
		# the password goes by a subshell's variable, not this shell's environment; -o none: nothing is printed
		(
			# shellcheck disable=SC1091
			. "$dir/vm.env"
			az vm create -n "$vm" -g "$rg" -l "$location" --image "$image" --size "$size" \
				--admin-username "$EKM_VM_ADMIN_USER" --admin-password "$EKM_VM_ADMIN_PASSWORD" \
				--public-ip-sku Standard --public-ip-address-dns-name "$dns" --nsg "$nsg" -o none
		)
	fi
	if ! az sql vm show -n "$vm" -g "$rg" -o none 2>/dev/null; then
		say "SQL IaaS Agent extension: PAYG, SQL authentication, TCP $sql_user@1433"
		# --sql-mgmt-type Full is the default and the flag is deprecated in the az CLI, so it is not passed
		(
			# shellcheck disable=SC1091
			. "$dir/vm.env"
			az sql vm create -n "$vm" -g "$rg" -l "$location" --license-type PAYG \
				--connectivity-type PUBLIC --port 1433 \
				--sql-auth-update-username "$EKM_SQL_USER" --sql-auth-update-pwd "$EKM_SQL_PASSWORD" -o none
		)
	fi
	# the extension or a portal default may add an inbound rule from anywhere: only ours stay
	for r in $(az network nsg rule list -g "$rg" --nsg-name "$nsg" \
		--query "[?direction=='Inbound' && access=='Allow' && name!='allow-rdp-caller' && name!='allow-sql-caller'].name" -o tsv); do
		say "NSG: removing inbound rule $r (not this script's)"
		az network nsg rule delete -g "$rg" --nsg-name "$nsg" -n "$r" -o none
	done

	# 5. the Connector, the registry key, EKM, the credential, the asymmetric keys - on the VM
	ekm_setup
	info
}

# The PowerShell run on the VM. Its secrets arrive as protected parameters of a managed run command (encrypted at
# rest, not returned by a show), reach sqlcmd as environment variables - sqlcmd resolves $(VAR) from the environment -
# and are never written to a file, a command line or the output.
#
# The steps and the T-SQL follow Learn, "Set up Transparent Data Encryption with Azure Key Vault for SQL Server"
# (https://learn.microsoft.com/sql/relational-databases/security/encryption/set-up-transparent-data-encryption-with-azure-key-vault-for-sql-server,
# formerly "setup-steps-for-extensible-key-management-using-the-azure-key-vault"):
#   - prerequisite: the Visual C++ Redistributable for Visual Studio 2015 (SQL Server 2016-2025); SQL Server 2022's
#     setup installs the 2015-2022 runtime, checked and installed only if missing;
#   - step 3: the Connector installs to C:\Program Files\SQL Server Connector for Microsoft Azure Key Vault, and
#     Microsoft.AzureKeyVaultService.EKM.dll is the provider;
#   - step 4: HKLM\SOFTWARE\Microsoft\SQL Server Cryptographic Provider, Full Control for the SQL Server service's
#     account, then a restart of the service;
#   - step 5: sp_configure 'EKM provider enabled'; CREATE CRYPTOGRAPHIC PROVIDER AzureKeyVault_EKM FROM FILE = <dll>;
#     CREATE CREDENTIAL ... WITH IDENTITY = '<vault name>' (public Azure: the name, not the URI),
#     SECRET = '<client id without hyphens><client secret>' FOR CRYPTOGRAPHIC PROVIDER AzureKeyVault_EKM;
#     ALTER LOGIN ... ADD CREDENTIAL; CREATE ASYMMETRIC KEY ... FROM PROVIDER [AzureKeyVault_EKM]
#     WITH PROVIDER_KEY_NAME = '<vault key name>', CREATION_DISPOSITION = OPEN_EXISTING.
# The run command is SYSTEM, which is not a sysadmin on the image: the T-SQL runs as the SQL login the IaaS
# extension made (a sysadmin), and that login is the one the credential is mapped to - the one that backs up.
ekm_ps() {
	cat <<'PS'
param([string]$VaultName, [string]$KeyNames, [string]$ConnectorUrl, [string]$SqlUser, [string]$SqlPassword,
      [string]$ClientIdNoHyphens, [string]$ClientSecret)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Say($m) { Write-Output "ekm_live(vm): $m" }

# the Visual C++ 2015-2022 runtime, x64
$vc = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64' -ErrorAction SilentlyContinue
if (-not $vc -or $vc.Installed -ne 1) {
  Say 'installing the Visual C++ 2015-2022 x64 runtime'
  $vcexe = Join-Path $env:TEMP 'vc_redist.x64.exe'
  Invoke-WebRequest -UseBasicParsing -Uri 'https://aka.ms/vs/17/release/vc_redist.x64.exe' -OutFile $vcexe
  $p = Start-Process $vcexe -ArgumentList '/install','/quiet','/norestart' -Wait -PassThru
  if ($p.ExitCode -notin 0,1638,3010) { throw "vc_redist exited $($p.ExitCode)" }
}

# the Connector
$dll = 'C:\Program Files\SQL Server Connector for Microsoft Azure Key Vault\Microsoft.AzureKeyVaultService.EKM.dll'
if (-not (Test-Path $dll)) {
  $msi = Join-Path $env:TEMP 'SQLServerConnectorforMicrosoftAzureKeyVault.msi'
  try {
    Invoke-WebRequest -UseBasicParsing -Uri $ConnectorUrl -OutFile $msi
  } catch {
    Say "the Connector's MSI could not be downloaded from $ConnectorUrl"
    Say 'by hand: open https://www.microsoft.com/en-us/download/details.aspx?id=45344, copy the MSI link,'
    Say 'and rerun up with TRESOR_EKM_CONNECTOR_URL=<that link> (or RDP in and install it, then rerun up)'
    exit 2
  }
  $sig = Get-AuthenticodeSignature $msi
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "the MSI is not signed by Microsoft ($($sig.Status)): not installed"
  }
  Say 'installing the SQL Server Connector for Microsoft Azure Key Vault'
  $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$env:TEMP\ekm-connector.log`"" -Wait -PassThru
  if ($p.ExitCode -notin 0,3010) { throw "msiexec exited $($p.ExitCode) (log: $env:TEMP\ekm-connector.log)" }
  if (-not (Test-Path $dll)) {
    $found = Get-ChildItem 'C:\Program Files' -Recurse -Filter 'Microsoft.AzureKeyVaultService.EKM.dll' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $found) { throw 'the Connector installed, but Microsoft.AzureKeyVaultService.EKM.dll is not found' }
    $dll = $found.FullName
  }
}
Say "provider dll: $dll"

# the registry key the provider needs, Full Control for the SQL Server service's account
$svc = Get-CimInstance Win32_Service -Filter "Name='MSSQLSERVER'"
$reg = 'HKLM:\SOFTWARE\Microsoft\SQL Server Cryptographic Provider'
$restart = $false
if (-not (Test-Path $reg)) { New-Item -Path $reg -Force | Out-Null; $restart = $true }
$acl = Get-Acl $reg
$has = $acl.Access | Where-Object { $_.IdentityReference -eq $svc.StartName -and $_.RegistryRights -match 'FullControl' }
if (-not $has) {
  $rule = New-Object System.Security.AccessControl.RegistryAccessRule($svc.StartName, 'FullControl', 'ContainerInherit', 'None', 'Allow')
  $acl.SetAccessRule($rule)
  Set-Acl -Path $reg -AclObject $acl
  $restart = $true
}
if ($restart) {
  Say "registry key set for $($svc.StartName): restarting SQL Server"
  Restart-Service MSSQLSERVER -Force
  Start-Service SQLSERVERAGENT -ErrorAction SilentlyContinue
}

# sqlcmd: the login's password and the credential's secret by the environment only
$env:SQLCMDPASSWORD = $SqlPassword
$env:EKM_SECRET = "$ClientIdNoHyphens$ClientSecret"
$env:EKM_VAULT = $VaultName
$env:EKM_DLL = $dll
$env:EKM_LOGIN = $SqlUser
function Sql($file) {
  & sqlcmd -S 'tcp:localhost,1433' -U $SqlUser -b -I -i $file
  if ($LASTEXITCODE -ne 0) { throw "sqlcmd failed ($LASTEXITCODE)" }
}
for ($i = 0; $i -lt 30; $i++) {
  & sqlcmd -S 'tcp:localhost,1433' -U $SqlUser -b -Q 'SELECT 1' -h -1 | Out-Null
  if ($LASTEXITCODE -eq 0) { break }
  Start-Sleep 5
}

$setup = Join-Path $env:TEMP 'ekm-setup.sql'
@'
SET NOCOUNT ON;
USE master;
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'EKM provider enabled', 1; RECONFIGURE;
GO
IF NOT EXISTS (SELECT 1 FROM sys.cryptographic_providers WHERE name = 'AzureKeyVault_EKM')
  CREATE CRYPTOGRAPHIC PROVIDER AzureKeyVault_EKM FROM FILE = '$(EKM_DLL)';
GO
IF EXISTS (SELECT 1 FROM sys.credentials WHERE name = 'sysadmin_ekm_cred')
  ALTER CREDENTIAL sysadmin_ekm_cred WITH IDENTITY = '$(EKM_VAULT)', SECRET = '$(EKM_SECRET)';
ELSE
  CREATE CREDENTIAL sysadmin_ekm_cred WITH IDENTITY = '$(EKM_VAULT)', SECRET = '$(EKM_SECRET)'
    FOR CRYPTOGRAPHIC PROVIDER AzureKeyVault_EKM;
GO
IF NOT EXISTS (SELECT 1 FROM sys.server_principal_credentials pc
               JOIN sys.credentials c ON c.credential_id = pc.credential_id
               WHERE pc.principal_id = SUSER_ID('$(EKM_LOGIN)') AND c.name = 'sysadmin_ekm_cred')
  ALTER LOGIN [$(EKM_LOGIN)] ADD CREDENTIAL sysadmin_ekm_cred;
GO
'@ | Set-Content -Path $setup -Encoding UTF8
Say 'EKM enabled, provider AzureKeyVault_EKM, credential sysadmin_ekm_cred'
Sql $setup

# the keys, in a new session (the credential just mapped to the login)
$keys = Join-Path $env:TEMP 'ekm-keys.sql'
$sql = "SET NOCOUNT ON;`r`nUSE master;`r`nGO`r`n"
foreach ($k in $KeyNames.Split(',')) {
  $s = $k.Replace('-', '_')
  $sql += "IF NOT EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE name = '$s')`r`n" +
          "  CREATE ASYMMETRIC KEY [$s] FROM PROVIDER [AzureKeyVault_EKM]`r`n" +
          "    WITH PROVIDER_KEY_NAME = '$k', CREATION_DISPOSITION = OPEN_EXISTING;`r`nGO`r`n"
}
$sql += "SELECT name, algorithm_desc, key_length FROM sys.asymmetric_keys WHERE name LIKE 'ekm[_]%';`r`nGO`r`n"
Set-Content -Path $keys -Value $sql -Encoding UTF8
Say "asymmetric keys from the vault: $KeyNames"
Sql $keys

Remove-Item $setup, $keys -ErrorAction SilentlyContinue
Remove-Item Env:\SQLCMDPASSWORD, Env:\EKM_SECRET -ErrorAction SilentlyContinue
Say 'done'
PS
}

ekm_setup() {
	[ -s "$dir/connector.env" ] && [ -s "$dir/vm.env" ] || die "$dir/connector.env or vm.env is missing: rerun up"
	ps="$(mktemp)"
	ekm_ps >"$ps"
	run=ekm-setup
	az vm run-command delete -g "$rg" --vm-name "$vm" --name "$run" --yes -o none 2>/dev/null || true
	say "on the VM: the Connector, the registry key, EKM, the credential, the keys (a few minutes)"
	key_names="$(for k in "${keys[@]}"; do printf '%s,' "${k%%:*}"; done)"
	status=0
	(
		# shellcheck disable=SC1091
		. "$dir/connector.env"
		# shellcheck disable=SC1091
		. "$dir/vm.env"
		# the secret's characters are quoted into T-SQL by sqlcmd: refuse one with a quote
		case "$EKM_CLIENT_SECRET$EKM_SQL_PASSWORD" in *"'"*) die "a secret holds a quote: not usable in T-SQL" ;; esac
		az vm run-command create -g "$rg" --vm-name "$vm" --name "$run" -l "$location" \
			--script @"$ps" --async-execution false --timeout-in-seconds 3600 \
			--parameters "VaultName=$vault" "KeyNames=${key_names%,}" "ConnectorUrl=$connector_url" \
			"SqlUser=$EKM_SQL_USER" \
			--protected-parameters "SqlPassword=$EKM_SQL_PASSWORD" "ClientIdNoHyphens=${EKM_CLIENT_ID//-/}" \
			"ClientSecret=$EKM_CLIENT_SECRET" -o none
	) || status=$?
	rm -f "$ps"
	# the script's output and errors: what it did, never a secret (the protected parameters are not returned)
	az vm run-command show -g "$rg" --vm-name "$vm" --name "$run" --instance-view \
		--query 'instanceView.[executionState, to_string(exitCode), output, error]' -o tsv 2>/dev/null || true
	# shellcheck disable=SC2016 # a JMESPath literal, not a shell expansion
	result="$(az vm run-command show -g "$rg" --vm-name "$vm" --name "$run" --instance-view \
		--query 'instanceView.[executionState, to_string(exitCode)] | join(`:`, @)' -o tsv 2>/dev/null || true)"
	az vm run-command delete -g "$rg" --vm-name "$vm" --name "$run" --yes -o none 2>/dev/null || true
	[ "$status" = 0 ] && [ "$result" = "Succeeded:0" ] || die "the VM step did not succeed ($result)"
}

info() {
	own_group || die "$rg is not this script's (no tag tresor-live=$tag) or does not exist"
	ip="$(az vm show -d -n "$vm" -g "$rg" --query publicIps -o tsv 2>/dev/null || true)"
	fqdn="$(az vm show -d -n "$vm" -g "$rg" --query fqdns -o tsv 2>/dev/null || true)"
	echo "vm:         $vm  ip ${ip:-?}  fqdn ${fqdn:-?}  (RDP 3389, admin $admin_user)"
	echo "sql:        ${fqdn:-$ip},1433  login $sql_user (SQL authentication)"
	echo "vault:      $vault  https://$vault.vault.azure.net/"
	for k in "${keys[@]}"; do
		name="${k%%:*}"
		kid="$(az keyvault key show --vault-name "$vault" -n "$name" --query key.kid -o tsv 2>/dev/null || echo '?')"
		echo "key:        $name  sql ${name//-/_}  $kid"
	done
	echo "container:  https://$storage.blob.core.windows.net/$container"
	echo "app:        $(az group show -n "$rg" --query 'tags."tresor-ekm-app"' -o tsv) (the Connector's client id)"
	echo "files (0600, secrets):"
	for f in connector.env vm.env storage.env backup_url_credential.sql; do
		echo "  $dir/$f"
	done
	echo "backup:     BACKUP DATABASE d TO URL = 'https://$storage.blob.core.windows.net/$container/d.bak'"
	echo "              WITH ENCRYPTION (ALGORITHM = AES_256, SERVER ASYMMETRIC KEY = ekm_rsa2048);"
}

down() {
	own_group || die "$rg is not this script's (no tag tresor-live=$tag) or does not exist: not deleted"
	tagged="$(az group show -n "$rg" --query 'tags."tresor-vault"' -o tsv)"
	app="$(az group show -n "$rg" --query 'tags."tresor-ekm-app"' -o tsv)"
	say "deleting $rg"
	az group delete -n "$rg" --yes -o none
	if [ -n "$app" ]; then
		say "deleting the Entra app $app and its service principal"
		obj="$(az ad app show --id "$app" --query id -o tsv 2>/dev/null || true)"
		az ad sp delete --id "$app" -o none 2>/dev/null || true
		az ad app delete --id "$app" -o none 2>/dev/null || true
		# out of the directory's deleted items too, so the 30-day soft delete leaves nothing
		if [ -n "$obj" ]; then
			az rest -m DELETE -u "https://graph.microsoft.com/v1.0/directory/deletedItems/$obj" -o none 2>/dev/null || true
		fi
	fi
	# only the vault the group's tag names, and only when it is the one this script derives
	if [ -n "$tagged" ] && [ "$tagged" = "$vault" ]; then
		say "purging $vault"
		az keyvault purge -n "$vault" -l "$location" -o none 2>/dev/null || true
	else
		echo "ekm_live: the group named vault '$tagged', this script '$vault': not purged" >&2
	fi
	rm -rf "$dir"
	say "removed $dir"
}

case "${1:-}" in
up) up ;;
info) info ;;
down) down ;;
*)
	echo "usage: ekm_live.sh up | info | down" >&2
	exit 1
	;;
esac
