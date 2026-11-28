#!/usr/bin/env bash
# The mint's unwrap by a key in Key Vault, live (spec 039, phase 2): a resource group of its own, a Key Vault on the
# RBAC permission model (purge protection off, so down purges it), and one RSA key, `sqlbackup`, whose two versions are
# SQL Server's two sample certificates' keys - imported, non-exportable. check runs the service (a memory store, the
# test IdP) with an azkv source over the vault and the az CLI's login, writes an mssql_backup_key with both
# certificates and unwrap 'mint+unwrap://azkv/<vault>/sqlbackup', mints the samples' wrapped keys and compares them to
# the expected PLAINTEXTKEYBLOBs; then imports a new version (a rotation: the synthetic rsa2048 key), adds its
# certificate, mints its vector, and mints the old two again. PASS/FAIL per step; nothing is printed of a key, an
# input or a value.
#
#   scripts/dev/akv_unwrap_live.sh up       # create (idempotent): the group, the vault, the key's two versions
#   scripts/dev/akv_unwrap_live.sh check    # run the check against what exists (each run adds a version: the rotation)
#   scripts/dev/akv_unwrap_live.sh down     # delete the resource group, and purge the vault
#
# Environment: AZURE_SUBSCRIPTION (default: the az CLI's), TRESOR_LIVE_RG (tresor-server-unwrap),
# TRESOR_LIVE_LOCATION (northeurope), TRESOR_LIVE_VAULT (tresor-unwrap-<8 hex of the subscription>),
# TRESOR_MINT_DATA (~/projects/hugr-lab/tresor/test/data/mint: tresor's test keys, PEM, and vectors.json).
#
# The group is tagged tresor-live=akv-unwrap and tresor-vault=<vault> by up; down deletes only a group so tagged,
# and purges only the vault its tag names. The run uses the signed-in user as the service, with Key Vault Crypto
# Officer: it does not verify the service's minimal role (keys/read, keys/unwrap/action, keys/decrypt/action).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
rg="${TRESOR_LIVE_RG:-tresor-server-unwrap}"
location="${TRESOR_LIVE_LOCATION:-northeurope}"
data="${TRESOR_MINT_DATA:-$HOME/projects/hugr-lab/tresor/test/data/mint}"
if [ -n "${AZURE_SUBSCRIPTION:-}" ]; then az account set --subscription "$AZURE_SUBSCRIPTION"; fi
sub="$(az account show --query id -o tsv)"
vault="${TRESOR_LIVE_VAULT:-tresor-unwrap-${sub:0:8}}"
key=sqlbackup # Key Vault refuses the name "backup"

need_data() {
	for f in sample_enc_cert.key.pem sample_tde_cert.key.pem rsa2048.key.pem vectors.json; do
		[ -f "$data/$f" ] || {
			echo "akv_unwrap_live: $data/$f is missing (TRESOR_MINT_DATA: tresor's test/data/mint)" >&2
			exit 1
		}
	done
}

tag=akv-unwrap

# own_group: the group exists and is this script's (its tag); else nothing is touched
own_group() {
	[ "$(az group show -n "$rg" --query 'tags."tresor-live"' -o tsv 2>/dev/null)" = "$tag" ]
}

up() {
	need_data
	if az group show -n "$rg" -o none 2>/dev/null && ! own_group; then
		echo "akv_unwrap_live: $rg exists and is not this script's (no tag tresor-live=$tag): not touched" >&2
		exit 1
	fi
	echo "akv_unwrap_live: resource group $rg in $location"
	az group create -n "$rg" -l "$location" --tags "tresor-live=$tag" "tresor-vault=$vault" -o none
	if ! az keyvault show -n "$vault" -g "$rg" -o none 2>/dev/null; then
		if az keyvault show-deleted -n "$vault" -o none 2>/dev/null; then
			echo "akv_unwrap_live: key vault $vault was deleted, not purged: recovering it"
			az keyvault recover -n "$vault" -o none
		else
			echo "akv_unwrap_live: key vault $vault (RBAC, purge protection off)"
			# purge protection stays off (the default; az refuses an explicit false), so down can purge
			az keyvault create -n "$vault" -g "$rg" -l "$location" --enable-rbac-authorization true \
				--retention-days 7 -o none
		fi
	fi
	me="$(az ad signed-in-user show --query id -o tsv)"
	scope="$(az keyvault show -n "$vault" -g "$rg" --query id -o tsv)"
	# the developer imports the key (Crypto Officer) and, in check, is the service too; the service's own role
	# would be Key Vault Crypto User, on the key only
	role="Key Vault Crypto Officer"
	if [ -z "$(az role assignment list --assignee "$me" --role "$role" --scope "$scope" --query '[0].id' -o tsv)" ]; then
		az role assignment create --assignee-object-id "$me" --assignee-principal-type User \
			--role "$role" --scope "$scope" -o none || {
			echo "akv_unwrap_live: $role could not be assigned - Owner or User Access Administrator is needed on $rg" >&2
			exit 1
		}
	fi
	ready=0
	for _ in $(seq 30); do
		if az keyvault key list --vault-name "$vault" -o none 2>/dev/null; then
			ready=1
			break
		fi
		sleep 10 # the role assignment takes a while to reach the vault
	done
	[ "$ready" = 1 ] || {
		echo "akv_unwrap_live: the vault still refuses the signed-in user after 5 minutes" >&2
		exit 1
	}
	if ! az keyvault key show --vault-name "$vault" -n "$key" -o none 2>/dev/null; then
		# version 1: the backup certificate's key; version 2: the TDE certificate's - as an administrator imports
		# SQL Server's keys (unwrapKey and decrypt only, not exportable); -o none: az would print the public JWK
		for pem in sample_enc_cert.key.pem sample_tde_cert.key.pem; do
			echo "akv_unwrap_live: importing $pem as a version of $key"
			az keyvault key import --vault-name "$vault" -n "$key" --pem-file "$data/$pem" --ops unwrapKey decrypt -o none
		done
	fi
	echo "akv_unwrap_live: $key has $(az keyvault key list-versions --vault-name "$vault" -n "$key" --query 'length(@)' -o tsv) version(s)"
}

check() {
	need_data
	echo "akv_unwrap_live: minting with mint+unwrap://azkv/$vault/$key"
	out="$(mktemp)"
	status=0
	(cd "$root" && GOWORK=off TRESOR_LIVE_VAULT="$vault" TRESOR_LIVE_KEY="$key" TRESOR_MINT_DATA="$data" \
		go test -tags live -count=1 -run TestLiveMintAzureKeyVault -v ./internal/api) >"$out" 2>&1 || status=$?
	# the steps, as the test logged them: PASS or FAIL and what - never a key, an input or a value
	sed -nE 's/^[[:space:]]*unwrap_akv_live_test\.go:[0-9]+: +((PASS|FAIL): .*)$/\1/p' "$out"
	if [ "$status" != 0 ]; then
		echo "akv_unwrap_live: FAIL - the test's output:" >&2
		cat "$out" >&2
		rm -f "$out"
		exit 1
	fi
	rm -f "$out"
	echo "akv_unwrap_live: PASS"
}

down() {
	if ! own_group; then
		echo "akv_unwrap_live: $rg is not this script's (no tag tresor-live=$tag) or does not exist: not deleted" >&2
		exit 1
	fi
	tagged="$(az group show -n "$rg" --query 'tags."tresor-vault"' -o tsv)"
	echo "akv_unwrap_live: deleting $rg"
	az group delete -n "$rg" --yes -o none
	# only the vault the group's tag names, and only when it is the one this script derives
	if [ -n "$tagged" ] && [ "$tagged" = "$vault" ]; then
		az keyvault purge -n "$vault" -l "$location" -o none 2>/dev/null || true
	else
		echo "akv_unwrap_live: the group named vault '$tagged', this script '$vault': not purged" >&2
	fi
}

case "${1:-}" in
up) up ;;
check) check ;;
down) down ;;
*)
	echo "usage: akv_unwrap_live.sh up | check | down" >&2
	exit 1
	;;
esac
