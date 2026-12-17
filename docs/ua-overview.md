# pq-wallet

Квантово-стійкий шар для **існуючого** Bitcoin Core гаманця: реалізація SLH-DSA (FIPS 205)
чистим JS, деривація ключів, форматування виходів, аудит експозиції UTXO і CLI для доказів.

Це не альткоїн і не форк мережі. Повний аналіз тут: [`docs/pq-bitcoin-core-wallet.md`](pq-bitcoin-core-wallet.md).
Англійська версія цього огляду — у головному [`README.md`](../README.md).

## Що перевірено (факти, а не наміри)

| поверх | перевірка | результат |
|---|---|---|
| SLH-DSA keyGen | NIST ACVP, `revision=FIPS205`, 12 наборів | **120/120** байт-в-байт |
| SLH-DSA sigVer | ACVP, включаючи 36 негативних на набір | **504/504** |
| SLH-DSA sigGen | ACVP, 52 вектори на набір | **624/624** на всіх 12 наборах |
| bech32/bech32m | вектори BIP-350 (8 валідних + 14 битих) | **74/74** у `test/wallet.mjs` |
| деривація ключів | детермінізм, незалежність індексу й набору | теж у 74 |
| класифікація експозиції | P2PKH/P2SH/P2WPKH/P2WSH/P2TR/bare + reuse | **27/27** у `test/exposure.mjs` |

Ключовий момент: самоперевірка (власний sign∘verify) **не** знаходить два баги, які знайшов
ACVP — див. §7 документації. Тому вектори тут обов'язкові, а не «приємна додатковість».

## Запуск

Залежностей немає — лише Node ≥ 20 (`node:crypto` дає SHAKE128/256 й HMAC).

```sh
node test/kat.mjs                          # SHAKE-128s: keyGen + sigVer + sigGen
node test/kat.mjs --set=SHA2-256f         # будь-який з 12 наборів
node test/kat.mjs --suite=sigver          # лише один тест-клас
sh test/all-sets.sh                        # sigGen по всім 12 наборах у vectors/
node test/wallet.mjs                        # гаманцевий шар
node test/exposure.mjs                      # аудит експозиції
```

У репо лежать лише вектори, потрібні для команд вище (12 наборів для keyGen і SHAKE-128s для
sigVer/sigGen) плюс логи-свідоцтва. Сирі дампи ACVP (133 MB) не перерозповсюджуються звідси —
як їх нарізати самостійно, описано у [`vectors/README.md`](../vectors/README.md).

## CLI

```sh
# доказ: з master-сіда -> SLH-DSA-ключ -> адресна програма -> OP_RETURN-скрипт
node tools/attest.mjs --seed=<hex, щонайменше 32 байти> --index=5 --set=SHAKE-128s \
                      --msg=<hex sighash> --out=vectors/att.json

# перевірка: параметри беруться з set_id всередині самого доказу, нічого не підказуємо
node tools/attest.mjs --verify --commit=vectors/att.json --msg=<той самий sighash>
node tools/attest.mjs --verify --commit=vectors/att.json --msg=<інший sighash>   # -> false

# аудит реального гаманця: bitcoin-cli listunspent > utxos.json
# (у репо є готовий приклад: fixtures/listunspent.json + fixtures/reuse.json)
node tools/attest.mjs --audit=fixtures/listunspent.json --spends=fixtures/reuse.json
node tools/attest.mjs --audit=utxos.json --spends=reuseCounts.json
```

Приклад із fixture дає 5 виходів на 5.00100000 BTC: 2 `revealed` (1.251 BTC — розкритий ключ
і повторно використана taproot-адреса), 2 `hash160` (0.75 BTC), 1 `short` (3.0 BTC P2WSH) — і
працює саме в цьому порядку, попри те, що найбільша сума лежить в іншому класі.

## Швидкість

```sh
node test/bench.mjs                    # медіана keygen/sign/verify по всіх 12 наборах
node test/bench.mjs --set=SHAKE-128s --reps=5
```

Числа — у §7.1 документації. Знімати на вільному CPU: `all-sets.sh`, що йде паралельно,
перебільшує час приблизно вдвічі.

Аудит сортує виходи за класом ризику, а не за сумою, бо клас визначає **лікування**:

- `revealed` — публічний ключ уже в ланцюзі, це Shor: зняти негайно, годинника не треба;
- `hash160` — 160-бітний хеш проти Гровера = ~80 біт: консолідувати, змінити гігієну адрес;
- `short` — у ланцюзі лише зобов'язання, ключ з'являється в момент витрати: перегони блок;
- `burned` — непризначена witness-версія: валідатор приймає такий вихід, але витратити може будь-хто.

## Структура

```
src/pq/      params.mjs (FIPS 205 Table 2 + похідні розміри)
             hash.mjs   (SHAKE/SHA2/HMAC/MGF1 + pre-hash OID)
             slhdsa.mjs (WOTS+, XMSS, hypertree, FORS, sign/verify, обидві інстанціації хешів)
src/wallet/  keys.mjs     (SK.seed/SK.prf/PK.seed з master за індексом)
             bech32.mjs   (BIP-173/350, witness program 2..40)
             output.mjs   (програма виходу, set_id, OP_RETURN-фреймінг, witness v2)
             exposure.mjs (класифікація ризику за scriptPubKey + аудит)
tools/attest.mjs  — три режими: build / verify / audit
test/          kat.mjs, extract.mjs, wallet.mjs, exposure.mjs, all-sets.sh, probe-region.mjs
docs/          повний аналіз з посиланнями на файл:лінію Bitcoin Core master
```

## Чого тут навмисне немає

- Консенсусного коду й софт-форку: режим C потребує `ScriptPubKeyMan`, PSBT-полів і buried deployment —
  це зміна в Bitcoin Core, а не в цьому репо. Тут тільки формат доказу й ключі.
- Схеми з прихованою сумою (ML-KEM + SLH-DSA): це інший шар і інша валідація, не тут.
- Екзотичних параметрів: лише ті 12 наборів, які має FIPS 205, бо лише для них є офіційні вектори.
