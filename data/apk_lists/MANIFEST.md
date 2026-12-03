# APK hash lists

SHA-256 of the APK file, lower case. Malradar and LAMD samples can be obtained from their original sources using these hashes. No APK files are distributed here.

| list | rows | unique | malicious | benign | datasets |
|---|---|---|---|---|---|
| main | 8300 | 8300 | 4150 | 4150 | LAMDBEN1: 898, LAMDBEN2: 1457, LAMDBEN3: 1795, Malradar-0: 962, Malradar-1: 976, Malradar-2: 930, Malradar-3: 1279, Malradar-4: 3 |
| temporal | 869 | 869 | 433 | 436 | Benign_2025: 217, Benign_2026: 219, Malware_2025: 217, Malware_2026: 216 |
| obfuscated | 1780 | 1780 | 890 | 890 | LAMDBEN: 890, Malradar: 890 |

## Overlap between lists

| a | b | shared |
|---|---|---|
| main | temporal | 0 |
| main | obfuscated | 198 |
| temporal | obfuscated | 0 |

## File checksums (SHA-256)

- `main.txt` `11d0dc7bfc740da1b93d07387f817fff5e38231443aa639f28069fe9d0224596`
- `main_benign.txt` `59d52277fe9cf76ca500b64c274c8f4ef86a680cd00769f337e6f3dc8f90e1ce`
- `main_malicious.txt` `152f684146856da0015d620bc9b41e39ae659fcbc045606d50dd920e6e48fcc6`
- `obfuscated.txt` `ef47a8a0976d99ea4b7b89d6203371a0c543ea91befbb4d845d76dd8e7d7da02`
- `obfuscated_CF.txt` `c90381f63b0842242f3673724692b701ed4d5fa16d56d2e0a1a8821e6ee39dd8`
- `obfuscated_ENC.txt` `6665e149430560712c5cbaa1be24f168bbd40e890ec59cae1f8606a18deb2bc1`
- `obfuscated_ENC_CF.txt` `051a016adc3f07bcab6624345570e9501429e81b8f021d28fe706d878341af3c`
- `obfuscated_ENC_RN.txt` `9fc7b6a625434e1a485cbcc2e637e461b60feef23c0bda23eccbb076dad85790`
- `obfuscated_ENC_RN_CF.txt` `fe8ae083fdbd5f9a39bc846fe040a495ae88e8634bee412ba596a8a0b19a9574`
- `obfuscated_ENC_RN_REF.txt` `2fb519c9e736a8d521a9100bdd1c89d4654d70369f4e32fb9d04c43c1942b160`
- `obfuscated_REF.txt` `0c55c517647428d4f28425d07fb15d9d967db861eca3bfd08c899d408c5d2a73`
- `obfuscated_RN.txt` `2fb519c9e736a8d521a9100bdd1c89d4654d70369f4e32fb9d04c43c1942b160`
- `obfuscated_RN_CF.txt` `83090e1cedac849b33a32e56b1fa91f8a9c819223283811f3be4700d0b279f39`
- `obfuscated_benign.txt` `fc26aaf2f05b153c7e0b210e9e66b8a3086cd88a7acc437a82be745289aa37cc`
- `obfuscated_malicious.txt` `6e01d228054b5494514deb06a032596e41e0b27b4f30a0c9370eb00dfc24406a`
- `obfuscated_originals.txt` `577d846ca6b361ebd512e665ce778413bbb5c8bfacac51b7d9c2e6a0350a781c`
- `temporal.txt` `3ed3c279d4a5db02eedb0b98ce3f1e242253f8b8316176cfa8fac34bc9b1990a`
- `temporal_benign.txt` `6bc69b31b76beacff08baa8fc14ab596a42952ba74d88b98d5fad758c3e07c63`
- `temporal_malicious.txt` `08ad5cce5890865a16ef45368c413e7db5279917fb9824f6ef51a5218048380d`
- `main.csv` `ae99df1b2148f6026329c3f90a2875353a53fb8d668e3326712047ce6bd5bc02`
- `main_benign.csv` `08a4c1b7ca40cc689981241a08f3d848280d19ac9645599a74a994b914dd58dd`
- `main_malicious.csv` `926ce5d80b17d0bd14ffea8ba4d455c2bd4e919d374091ffd00d3c12aaf4b962`
- `obfuscated.csv` `a6522af6ed769565a1d5a34d6ff13f6b2315c4ce560f09003336320f1f0fd59b`
- `obfuscated_benign.csv` `9258407e651fb620e62025a66b7a20d03a14f81b364643ff79a2b099a8944dee`
- `obfuscated_malicious.csv` `f607d5817752f00f98937a1184c9b281437398e4f38ca55e7331e7e931a26ddb`
- `temporal.csv` `a09bc5040e9d4735f74fbc61581e08b0dfd6225dd4f31e4a82eb8e94ab993d6b`
- `temporal_benign.csv` `4c042f8e6d11d38c1526ecb2871450b8df23c628a665f7f72a002f89271114c1`
- `temporal_malicious.csv` `a8ca86d8355e6b012e0c64d51aa3fa7cc3f2da2cfeaa1bf49ae6a7c84ca307ac`

## Notes from the build

- `main`: 35 rows are not 64-hex hashes (dropped), e.g. `nan`
- `temporal`: 35 rows are not 64-hex hashes (dropped), e.g. `nan`
- `obfuscated`: 35 rows are not 64-hex hashes (dropped), e.g. `nan`
- `obfuscated`: obfuscation flags found, 200 distinct original hashes; CF: 198, ENC: 198, ENC_CF: 192, ENC_RN: 197, ENC_RN_CF: 199, ENC_RN_REF: 200, REF: 199, RN: 200, RN_CF: 197
