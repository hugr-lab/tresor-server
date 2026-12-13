#!/usr/bin/env bash
# sign with keys in real cloud key stores, live (spec 046): Azure Key Vault and AWS KMS. Each cloud's check runs the
# service (a memory store, the test IdP) with the real clients (internal/api/sign_live_test.go): keys made for
# secrets, signed with and verified by the public keys served; a rotation; attached keys; made keys never a
# reference's; deletion as the store allows. PASS/FAIL per step; nothing is printed of a key, an input or a signature.
#
#   scripts/dev/sign_live.sh azure up|check|down
#   scripts/dev/sign_live.sh aws up|check|down
#
# Azure: the az CLI's login is the service. up makes a group (tagged tresor-live=sign), a vault for the made keys
# with the documented custom role only (plus keys/rotate/action, the run's own rotation step), and a "corp" vault
# with an attached key (Key Vault Crypto Officer). down deletes the group, purges both vaults, deletes the role.
#   AZURE_SUBSCRIPTION (default: the az CLI's), TRESOR_LIVE_RG (tresor-server-sign), TRESOR_LIVE_LOCATION
#   (northeurope).
#
# AWS: never the root profile. up, with an administrator's profile (TRESOR_AWS_ADMIN_PROFILE, default "default"),
# makes an IAM user tresor-sign-live with the documented service policy (conditioned on the tag tresor-sign:
# tresor-live) and the run's operator policy (an attached key tagged tresor-live-operator, aliases, ListKeys), its
# access key written straight into the profile tresor-live; then, as that user, the attached key and its alias.
# check runs as tresor-live. down schedules the attached key's deletion, deletes the alias, the access key, the
# user's policies and the user, and removes the profile.
#   AWS_REGION (eu-central-1).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cloud="${1:-}"
action="${2:-}"

azure() {
	rg="${TRESOR_LIVE_RG:-tresor-server-sign}"
	location="${TRESOR_LIVE_LOCATION:-northeurope}"
	if [ -n "${AZURE_SUBSCRIPTION:-}" ]; then az account set --subscription "$AZURE_SUBSCRIPTION"; fi
	sub="$(az account show --query id -o tsv)"
	made="tresor-sign-${sub:0:8}"
	corp="tresor-corp-${sub:0:8}"
	key=release-2026
	role="tresor-sign-live-${sub:0:8}"
	tag=sign
	own_group() { [ "$(az group show -n "$rg" --query 'tags."tresor-live"' -o tsv 2>/dev/null)" = "$tag" ]; }
	vault_up() { # name
		if ! az keyvault show -n "$1" -g "$rg" -o none 2>/dev/null; then
			if az keyvault show-deleted -n "$1" -o none 2>/dev/null; then
				az keyvault recover -n "$1" -o none
			else
				az keyvault create -n "$1" -g "$rg" -l "$location" --enable-rbac-authorization true --retention-days 7 -o none
			fi
		fi
	}
	assign() { # role vault
		local scope me
		me="$(az ad signed-in-user show --query id -o tsv)"
		scope="$(az keyvault show -n "$2" -g "$rg" --query id -o tsv)"
		if [ -z "$(az role assignment list --assignee "$me" --role "$1" --scope "$scope" --query '[0].id' -o tsv)" ]; then
			az role assignment create --assignee-object-id "$me" --assignee-principal-type User --role "$1" --scope "$scope" -o none
		fi
	}
	case "$action" in
	up)
		if az group show -n "$rg" -o none 2>/dev/null && ! own_group; then
			echo "sign_live: $rg exists and is not this script's: not touched" >&2
			exit 1
		fi
		echo "sign_live: group $rg ($location), vaults $made (made keys) and $corp (attached)"
		az group create -n "$rg" -l "$location" --tags "tresor-live=$tag" "tresor-vaults=$made,$corp" -o none
		vault_up "$made"
		vault_up "$corp"
		if [ -z "$(az role definition list --name "$role" --custom-role-only true --query '[0].id' -o tsv)" ]; then
			echo "sign_live: custom role $role (the documented role, and keys/rotate/action for the run's rotation)"
			az role definition create -o none --role-definition "$(
				cat <<JSON
{"Name": "$role", "Description": "tresor-server sign live run (spec 046): the service's documented role on its vault",
 "Actions": [], "NotActions": [],
 "DataActions": ["Microsoft.KeyVault/vaults/keys/create/action", "Microsoft.KeyVault/vaults/keys/read",
   "Microsoft.KeyVault/vaults/keys/sign/action", "Microsoft.KeyVault/vaults/keys/delete",
   "Microsoft.KeyVault/vaults/keys/purge/action", "Microsoft.KeyVault/vaults/keyrotationpolicies/read",
   "Microsoft.KeyVault/vaults/keyrotationpolicies/write", "Microsoft.KeyVault/vaults/keys/rotate/action"],
 "NotDataActions": [], "AssignableScopes": ["/subscriptions/$sub/resourceGroups/$rg"]}
JSON
			)"
			sleep 20 # a new role definition takes a while to be assignable
		fi
		assign "$role" "$made"
		assign "Key Vault Crypto Officer" "$corp"
		for _ in $(seq 30); do
			az keyvault key list --vault-name "$made" -o none 2>/dev/null && az keyvault key list --vault-name "$corp" -o none 2>/dev/null && break
			sleep 10
		done
		if ! az keyvault key show --vault-name "$corp" -n "$key" -o none 2>/dev/null; then
			echo "sign_live: the attached key $corp/$key (EC P-256, sign and verify)"
			az keyvault key create --vault-name "$corp" -n "$key" --kty EC --curve P-256 --ops sign verify -o none
		fi
		echo "sign_live: up"
		;;
	check)
		run TestLiveSignAzureKeyVault TRESOR_LIVE_SIGN_VAULT="$made" TRESOR_LIVE_CORP_VAULT="$corp" TRESOR_LIVE_CORP_KEY="$key"
		;;
	down)
		if ! own_group; then
			echo "sign_live: $rg is not this script's or does not exist: not deleted" >&2
		else
			echo "sign_live: deleting $rg"
			az group delete -n "$rg" --yes -o none
			for v in "$made" "$corp"; do az keyvault purge -n "$v" -l "$location" -o none 2>/dev/null || true; done
		fi
		if [ -n "$(az role definition list --name "$role" --custom-role-only true --query '[0].id' -o tsv)" ]; then
			az role definition delete --name "$role" -o none
		fi
		echo "sign_live: left - groups: $(az group list --query "[?name=='$rg'] | length(@)" -o tsv)," \
			"deleted vaults: $(az keyvault list-deleted --query "[?name=='$made' || name=='$corp'] | length(@)" -o tsv)," \
			"roles: $(az role definition list --name "$role" --custom-role-only true --query 'length(@)' -o tsv)"
		;;
	*) usage ;;
	esac
}

aws_() {
	export AWS_REGION="${AWS_REGION:-eu-central-1}"
	admin="${TRESOR_AWS_ADMIN_PROFILE:-default}"
	user=tresor-sign-live
	profile=tresor-live
	tag=tresor-live
	alias=alias/tresor-live-attached
	case "$action" in
	up)
		account="$(aws sts get-caller-identity --profile "$admin" --query Account --output text)"
		if ! aws iam get-user --user-name "$user" --profile "$admin" >/dev/null 2>&1; then
			echo "sign_live: IAM user $user"
			aws iam create-user --user-name "$user" --tags Key=tresor-live,Value=sign --profile "$admin" >/dev/null
		fi
		# the documented service policy (signing.md), tag tresor-sign: tresor-live, and the service's needs on an
		# attached key (tagged tresor-live-operator by the run)
		aws iam put-user-policy --user-name "$user" --policy-name tresor-sign-service --profile "$admin" --policy-document "$(
			cat <<JSON
{"Version": "2012-10-17", "Statement": [
 {"Effect": "Allow", "Action": ["kms:CreateKey", "kms:TagResource"], "Resource": "*",
  "Condition": {"StringEquals": {"aws:RequestTag/tresor-sign": "$tag"}}},
 {"Effect": "Allow", "Action": ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign", "kms:ScheduleKeyDeletion",
  "kms:ListResourceTags"], "Resource": "*", "Condition": {"StringEquals": {"aws:ResourceTag/tresor-sign": "$tag"}}},
 {"Effect": "Allow", "Action": ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign", "kms:ListResourceTags"],
  "Resource": "*", "Condition": {"StringEquals": {"aws:ResourceTag/tresor-live-operator": "true"}}}]}
JSON
		)"
		# the run's operator: its attached key, aliases tresor-live-*, the key list
		aws iam put-user-policy --user-name "$user" --policy-name tresor-sign-operator --profile "$admin" --policy-document "$(
			cat <<JSON
{"Version": "2012-10-17", "Statement": [
 {"Effect": "Allow", "Action": ["kms:CreateKey", "kms:TagResource"], "Resource": "*",
  "Condition": {"StringEquals": {"aws:RequestTag/tresor-live-operator": "true"}}},
 {"Effect": "Allow", "Action": ["kms:ScheduleKeyDeletion"], "Resource": "*",
  "Condition": {"StringEquals": {"aws:ResourceTag/tresor-live-operator": "true"}}},
 {"Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": [
  "arn:aws:kms:$AWS_REGION:$account:alias/tresor-live-*", "arn:aws:kms:$AWS_REGION:$account:key/*"]},
 {"Effect": "Allow", "Action": ["kms:ListKeys", "kms:ListAliases"], "Resource": "*"}]}
JSON
		)"
		if [ -z "$(aws configure get aws_access_key_id --profile "$profile" 2>/dev/null)" ]; then
			echo "sign_live: an access key for $user, into the profile $profile (never printed)"
			out="$(aws iam create-access-key --user-name "$user" --profile "$admin" --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)"
			aws configure set aws_access_key_id "$(cut -f1 <<<"$out")" --profile "$profile"
			aws configure set aws_secret_access_key "$(cut -f2 <<<"$out")" --profile "$profile"
			aws configure set region "$AWS_REGION" --profile "$profile"
			unset out
		fi
		for _ in $(seq 20); do aws sts get-caller-identity --profile "$profile" >/dev/null 2>&1 && break; sleep 3; done
		sleep 10 # IAM policies reach KMS a little later
		if ! aws kms describe-key --key-id "$alias" --profile "$profile" >/dev/null 2>&1; then
			echo "sign_live: the attached key (ECC_NIST_P256, tagged tresor-live-operator) and $alias"
			id="$(aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY --tags TagKey=tresor-live-operator,TagValue=true \
				--description "tresor-server sign live run: an attached key" --profile "$profile" --query KeyMetadata.KeyId --output text)"
			aws kms create-alias --alias-name "$alias" --target-key-id "$id" --profile "$profile"
		fi
		echo "sign_live: up"
		;;
	check)
		AWS_PROFILE="$profile" run TestLiveSignAWSKMS TRESOR_LIVE_AWS_TAG="$tag" TRESOR_LIVE_AWS_ATTACHED="$alias"
		;;
	down)
		if aws configure get aws_access_key_id --profile "$profile" >/dev/null 2>&1; then
			id="$(aws kms describe-key --key-id "$alias" --profile "$profile" --query KeyMetadata.KeyId --output text 2>/dev/null || true)"
			if [ -n "$id" ]; then
				aws kms delete-alias --alias-name "$alias" --profile "$profile" || true
				aws kms schedule-key-deletion --key-id "$id" --pending-window-in-days 7 --profile "$profile" >/dev/null || true
			fi
		fi
		for k in $(aws iam list-access-keys --user-name "$user" --profile "$admin" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null); do
			aws iam delete-access-key --user-name "$user" --access-key-id "$k" --profile "$admin"
		done
		for p in tresor-sign-service tresor-sign-operator; do
			aws iam delete-user-policy --user-name "$user" --policy-name "$p" --profile "$admin" 2>/dev/null || true
		done
		aws iam delete-user --user-name "$user" --profile "$admin" 2>/dev/null || true
		# the profile's lines go; the file's other profiles stay
		for f in ~/.aws/credentials ~/.aws/config; do
			[ -f "$f" ] && python3 -I - "$f" "$profile" <<'PY'
import re, sys
path, name = sys.argv[1], sys.argv[2]
text = open(path).read()
text = re.sub(r'(?ms)^\[(profile )?' + re.escape(name) + r'\]\n.*?(?=^\[|\Z)', '', text)
open(path, 'w').write(text)
PY
		done
		echo "sign_live: left - user: $(aws iam get-user --user-name "$user" --profile "$admin" >/dev/null 2>&1 && echo yes || echo no)"
		;;
	*) usage ;;
	esac
}

# run: the live test, its steps as logged - PASS or FAIL and what, never a value
run() { # test env...
	local test="$1" out status=0
	shift
	out="$(mktemp)"
	(cd "$root" && env "$@" GOWORK=off go test -tags live -count=1 -timeout 20m -run "^$test\$" -v ./internal/api) >"$out" 2>&1 || status=$?
	sed -nE 's/^[[:space:]]*sign_live_test\.go:[0-9]+: +((PASS|FAIL): .*)$/\1/p; s/^[[:space:]]*sign_live_test\.go:[0-9]+: +(  .*)$/\1/p' "$out"
	if [ "$status" != 0 ]; then
		echo "sign_live: FAIL - the test's output:" >&2
		grep -v "^time=" "$out" | tail -40 >&2
		rm -f "$out"
		exit 1
	fi
	rm -f "$out"
	echo "sign_live: PASS"
}

usage() {
	echo "usage: sign_live.sh azure|aws up|check|down" >&2
	exit 1
}

case "$cloud" in
azure) azure ;;
aws) aws_ ;;
*) usage ;;
esac
