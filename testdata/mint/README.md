# Test-only keys and vectors (spec 039)

Everything here is **test material**: public test certificates, their private keys and SQL Server's wrapped keys,
made for these tests only. No key here protects anything.

- `synthetic/`: mssql-extension's synthetic vectors (spec 087, R8): RSA 2048/3072/4096 × AES-128/192/256/3DES,
  RSA-OAEP. Each certificate (`.cer`, `.cert.pem`) and its key (`.key.pem`). `vectors.json` names the PVKs mssql
  made them from; they are not kept here: the service reads PEM only.
- `samples/` and `vectors.json`: SQL Server 2025's samples (a backup key, TDE DEKs), RSA-OAEP. The keys
  `sample_*.key.pem` were converted from mssql's PVKs (`vectors.json`'s `private_key_pvk`) with
  `openssl rsa -provider legacy -provider default -inform PVK -passin file:pvk_password -in <x>.pvk -out <x>.key.pem`.
- `v15/`: SQL Server 2019 and 2022, PKCS#1 v1.5 (tresor specs/050), from mssql-extension's
  `build/tresor_vectors_v15`: `<ver>__<set>__backup_key.*` under `<ver>__enc_cert`, `<ver>__<set>__tde_dek.*` under
  `<ver>__tde_cert`; `.wrapped.bin` is the key as the backup stores it, `.plaintextkeyblob.bin` the 44 bytes it
  unwraps to. The keys `<ver>__{enc,tde}_cert.key.pem` were converted, as above, from mssql's
  `build/fixtures087_<ver>/{enc_cert,tde_cert}.pvk` with that directory's `pvk_password`; each is checked to be its
  certificate's.
- `bounds/`: keys outside 1024-4096 bits (512, 4160), made with `openssl genrsa`, to be refused.
