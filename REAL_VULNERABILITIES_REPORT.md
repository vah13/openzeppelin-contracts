# РЕАЛЬНЫЕ УЯЗВИМОСТИ И СПОСОБЫ ОБХОДА ЗАЩИТЫ OpenZeppelin Contracts

## ⚠️ КРИТИЧЕСКИЕ СПОСОБЫ ОБХОДА

### 1. 🔴 **UNINITIALIZED IMPLEMENTATION HIJACKING**
**Файл**: Все контракты использующие `Initializable.sol`
**Вектор атаки**:
- Когда implementation contract деплоится, он НЕ инициализирован
- Атакующий может вызвать `initialize()` на самом implementation контракте
- Получить контроль над implementation = контроль над ВСЕМИ proxy

**Пример эксплойта**:
```solidity
// 1. Deployer деплоит MyToken implementation
MyToken implementation = new MyToken(); // НЕ инициализирован!

// 2. Атакующий front-run или сразу вызывает:
implementation.initialize(attacker_address); // ✅ Работает!

// 3. Теперь attacker контролирует implementation
// Все proxy указывающие на этот implementation под контролем
```

**Защита** (из кода OpenZeppelin):
```solidity
/// @custom:oz-upgrades-unsafe-allow constructor
constructor() {
    _disableInitializers(); // ✅ Блокирует инициализацию implementation
}
```

**Статус**: ⚠️ ТРЕБУЕТ РУЧНОЙ ЗАЩИТЫ - OpenZeppelin предупреждает, но не форсит

---

### 2. 🔴 **READ-ONLY REENTRANCY BYPASS**
**Файл**: `ReentrancyGuard.sol`, `ReentrancyGuardTransient.sol`
**Вектор атаки**:
- `nonReentrant` защищает только от записи
- `view` и `pure` функции БЕЗ `nonReentrantView` можно вызывать во время reentrancy
- Атакующий читает НЕПОСЛЕДОВАТЕЛЬНОЕ состояние

**Пример эксплойта**:
```solidity
contract Vulnerable {
    using ReentrancyGuard;

    function withdraw() external nonReentrant {
        uint amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool success,) = msg.sender.call{value: amount}(""); // ← Reentrancy тут
    }

    function getBalance(address user) external view returns (uint) {
        return balances[user]; // ❌ НЕТ nonReentrantView!
    }
}

contract Attacker {
    receive() external payable {
        // Во время withdraw, balance еще не обновлен
        uint fake_balance = vulnerable.getBalance(address(this));
        // ✅ Читаем старое значение! Используем для oracle manipulation
    }
}
```

**Защита**:
```solidity
function getBalance(address user) external view nonReentrantView returns (uint) {
    return balances[user]; // ✅ Блокирует чтение во время reentrancy
}
```

---

### 3. 🔴 **ERC20 APPROVE RACE CONDITION**
**Файл**: `ERC20.sol:120`
**Вектор атаки**: Классическая атака на `approve()`

**Эксплойт**:
```solidity
// Scenario:
// 1. Alice разрешает Bob тратить 100 токенов
token.approve(bob, 100);

// 2. Alice хочет изменить на 50
token.approve(bob, 50); // ← Транзакция в mempool

// 3. Bob видит это и front-run:
// - Сначала тратит 100 (до изменения)
token.transferFrom(alice, bob, 100); // ✅ Успех
// - Потом транзакция Alice майнится, approve становится 50
// - Bob тратит еще 50
token.transferFrom(alice, bob, 50); // ✅ Еще 50!

// Итого: Bob потратил 150 вместо 50!
```

**Защита OpenZeppelin**:
```solidity
// SafeERC20 предоставляет:
token.safeIncreaseAllowance(spender, 50);  // ✅ Безопасно
token.safeDecreaseAllowance(spender, 50); // ✅ Безопасно
```

**Статус**: ⚠️ `approve()` НЕБЕЗОПАСЕН, но это часть стандарта ERC20

---

### 4. 🔴 **CROSS-FUNCTION REENTRANCY**
**Файл**: `ReentrancyGuard.sol`
**Вектор атаки**: ReentrancyGuard защищает только функции с модификатором

**Эксплойт**:
```solidity
contract Vulnerable {
    function withdraw() external nonReentrant {
        uint amount = balances[msg.sender];
        balances[msg.sender] = 0;
        msg.sender.call{value: amount}(""); // Callback тут
    }

    function transfer(address to, uint amount) external {
        // ❌ НЕТ nonReentrant!
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
}

contract Attacker {
    receive() external payable {
        // Во время withdraw вызываем незащищенную функцию
        vulnerable.transfer(attacker, 1000); // ✅ Работает!
    }
}
```

**Защита**: Ставить `nonReentrant` на ВСЕ внешние функции изменяющие состояние

---

## 🟠 ВЫСОКИЙ РИСК

### 5. 🟠 **ERC4626 INFLATION/DONATION ATTACK**
**Файл**: `ERC4626.sol:24-39`
**Вектор атаки**: Манипуляция первым депозитом

**Эксплойт**:
```solidity
// Сценарий: Пустое хранилище ERC4626
// 1. Атакующий делает минимальный депозит
vault.deposit(1); // Получает 1 share

// 2. Атакующий делает прямой transfer (donation) в vault
asset.transfer(address(vault), 10000e18); // Огромная donation

// 3. Теперь 1 share = 10000e18 assets
// pricePerShare = totalAssets() / totalSupply() = 10000e18 / 1

// 4. Жертва делает депозит
victim.deposit(9999e18);
// shares = 9999e18 / 10000e18 = 0 shares (округление вниз!)
// ❌ Жертва теряет 9999e18, атакующий забирает все

// 5. Атакующий выходит
attacker.redeem(1); // Получает ~20000e18 tokens!
```

**Защита**:
- Первый депозит должен быть БОЛЬШИМ (минимум 1e6 токенов)
- Использовать `_decimalsOffset()` для виртуальных shares

**Статус**: ⚠️ ЗАДОКУМЕНТИРОВАНА, но разработчик должен защищаться вручную

---

### 6. 🟠 **PAUSABLE BYPASS**
**Файл**: `Pausable.sol`
**Вектор атаки**: Pausable защищает только помеченные функции

**Эксплойт**:
```solidity
contract Token is ERC20, Pausable {
    function transfer(address to, uint amount) public override whenNotPaused returns (bool) {
        return super.transfer(to, amount);
    }

    function transferFrom(address from, address to, uint amount) public override returns (bool) {
        // ❌ ЗАБЫЛИ whenNotPaused!
        return super.transferFrom(from, to, amount);
    }
}

// Когда контракт на паузе:
token.transfer(bob, 100); // ❌ Не работает (запаузено)
token.transferFrom(alice, bob, 100); // ✅ РАБОТАЕТ! Обход паузы!
```

**Защита**: Переопределить `_update()` с проверкой паузы вместо каждой функции

---

### 7. 🟠 **UUPS WITHOUT _authorizeUpgrade**
**Файл**: `UUPSUpgradeable.sol:127`
**Вектор атаки**: Забыть реализовать `_authorizeUpgrade()`

**Эксплойт**:
```solidity
contract VulnerableProxy is UUPSUpgradeable {
    // ❌ ЗАБЫЛИ реализовать _authorizeUpgrade!
    // function _authorizeUpgrade(address) internal override onlyOwner {}
}

// Компилятор выдаст ошибку, НО если abstract:
abstract contract VulnerableBase is UUPSUpgradeable {
    // ОК, это abstract
}

contract Implementation is VulnerableBase {
    // ❌ НЕ реализовали _authorizeUpgrade
    // Компилируется если _authorizeUpgrade не объявлена как virtual в базовом
}

// Атака:
attacker.upgradeToAndCall(malicious_implementation, ""); // ✅ Работает!
```

**Защита**: ВСЕГДА реализовывать `_authorizeUpgrade()` с проверкой доступа

---

### 8. 🟠 **FRONT-RUNNING GOVERNANCE PROPOSALS**
**Файл**: `Governor.sol`
**Вектор атаки**: Flash loan voting power

**Эксплойт**:
```solidity
// 1. Атакующий видит proposal в mempool
// 2. Берет flash loan огромного количества governance tokens
flashLoan(10_000_000 tokens);

// 3. Голосует с огромной силой
governor.castVote(proposalId, VOTE_FOR);

// 4. Возвращает flash loan в том же блоке
repayFlashLoan();

// ✅ Проголосовал с силой 10M без владения токенами!
```

**Защита**: Governor использует checkpoints (снимок баланса на момент создания proposal)

**Статус**: ✅ ЗАЩИЩЕНО через `ERC20Votes` checkpoints

---

### 9. 🟠 **SIGNATURE REPLAY ACROSS CHAINS**
**Файл**: `ERC20Permit.sol`, `EIP712.sol`
**Вектор атаки**: Replay подписи на другой сети

**Эксплойт**:
```solidity
// 1. Alice подписывает permit на Ethereum Mainnet
permit = sign(owner: alice, spender: bob, value: 1000, deadline: future);

// 2. Контракт деплоится на другой chain (Polygon) с тем же адресом
// 3. Атакующий replay подпись на Polygon
token_polygon.permit(alice, bob, 1000, deadline, v, r, s); // ✅ Работает!
```

**Защита**: EIP-712 включает `chainId` в domain separator

**Статус**: ✅ ЗАЩИЩЕНО, но только если используется EIP-712 правильно

---

## 🟡 СРЕДНИЙ РИСК

### 10. 🟡 **ACCESS CONTROL - DEFAULT_ADMIN_ROLE TRAP**
**Файл**: `AccessControl.sol:44-47`
**Вектор атаки**: DEFAULT_ADMIN сам себе admin

```solidity
// Deployer:
constructor() {
    _grantRole(DEFAULT_ADMIN_ROLE, deployer); // Deployer = admin
    _grantRole(MINTER_ROLE, minter);
}

// Проблема:
// DEFAULT_ADMIN_ROLE может управлять ВСЕМИ ролями, включая себя
// Если deployer compromised:
attacker_as_deployer.grantRole(DEFAULT_ADMIN_ROLE, attacker); // ✅ Работает
attacker.grantRole(MINTER_ROLE, attacker); // ✅ Может забрать все роли
```

**Защита**: Использовать `AccessControlDefaultAdminRules` с задержками

---

### 11. 🟡 **TIMELOCK ROLE MISCONFIGURATION**
**Файл**: `TimelockController.sol:146-150`
**Вектор атаки**: Неправильная конфигурация `onlyRoleOrOpenRole`

```solidity
// Если администратор случайно:
timelock.grantRole(EXECUTOR_ROLE, address(0));

// Теперь ЛЮБОЙ может execute:
attacker.execute(...); // ✅ Работает, т.к. address(0) имеет роль!
```

**Статус**: ⚠️ Опасная функция, требует осторожности

---

### 12. 🟡 **SAFEERC20 FALSE POSITIVE WITH CONSTRUCTOR**
**Файл**: `SafeERC20.sol:196, 239, 275`
**Вектор атаки**: `extcodesize` = 0 во время конструктора

```solidity
contract Token {
    constructor() {
        // Во время конструктора extcodesize(this) = 0
        SafeERC20.safeTransfer(other_token, recipient, amount);
        // Проверка: gt(extcodesize(token), 0) = false
        // ❌ Может считать несуществующий контракт успешным
    }
}
```

**Защита**: Не использовать SafeERC20 в конструкторах для непроверенных адресов

---

### 13. 🟡 **DOS VIA UNBOUNDED LOOPS**
**Файл**: `TimelockController.sol:126-133`
**Вектор атаки**: Слишком много proposers/executors

```solidity
constructor(uint256 minDelay, address[] memory proposers, address[] memory executors, address admin) {
    for (uint256 i = 0; i < proposers.length; ++i) { // ❌ Unbounded loop
        _grantRole(PROPOSER_ROLE, proposers[i]);
    }
}

// Атака:
address[] memory spam = new address[](100000); // Огромный массив
TimelockController timelock = new TimelockController(1 days, spam, spam, admin);
// ❌ Out of gas!
```

**Защита**: Лимитировать размер входных массивов

---

## ⚡ СПЕЦИФИЧНЫЕ СЦЕНАРИИ

### 14. **MULTICALL REENTRANCY**
**Файл**: `Multicall.sol`
**Проблема**: Можно вызвать одну функцию несколько раз в одном tx

```solidity
bytes[] memory calls = new bytes[](2);
calls[0] = abi.encodeCall(this.claim, (user));
calls[1] = abi.encodeCall(this.claim, (user)); // Та же функция дважды!

multicall(calls); // ❌ Может double-claim если нет защиты
```

---

### 15. **ERC1967 STORAGE COLLISION IF WRONG SLOTS**
**Файл**: `ERC1967Utils.sol:21`
**Проблема**: Если implementation использует тот же storage slot

```solidity
// Proxy использует:
bytes32 IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

// Если implementation случайно использует:
mapping(address => uint) public balances; // Может попасть в тот же slot!
// ❌ Коллизия storage!
```

**Защита**: ✅ ERC-1967 слоты специально выбраны чтобы избежать коллизий

---

## ВЫВОДЫ

### ✅ ХОРОШИЕ НОВОСТИ:
1. OpenZeppelin хорошо защищен от классических атак
2. Большинство уязвимостей требуют НЕПРАВИЛЬНОГО ИСПОЛЬЗОВАНИЯ библиотеки
3. Код хорошо документирован и предупреждает о рисках

### ⚠️ ПЛОХИЕ НОВОСТИ:
1. **Многие защиты НЕ АВТОМАТИЧЕСКИЕ** - требуют правильного использования
2. **Initialization hijacking** - очень опасна и легко забыть защиту
3. **Read-only reentrancy** - многие забывают про `nonReentrantView`
4. **ERC4626 inflation attack** - требует ручной защиты при deploy

### 🎯 ТОП-5 САМЫХ ОПАСНЫХ:
1. **Uninitialized Implementation** - полный захват контракта
2. **ERC4626 Donation Attack** - кража средств пользователей
3. **Read-only Reentrancy** - oracle manipulation
4. **Cross-function Reentrancy** - обход защиты
5. **ERC20 Approve Race** - double spending

---

**РЕКОМЕНДАЦИИ ДЛЯ РАЗРАБОТЧИКОВ:**

1. ✅ ВСЕГДА добавляйте `_disableInitializers()` в constructor upgradeable контрактов
2. ✅ Используйте `nonReentrantView` на всех view функциях читающих критическое состояние
3. ✅ Переопределяйте `_update()` вместо отдельных функций для Pausable
4. ✅ Первый депозит в ERC4626 должен быть большим
5. ✅ Всегда реализуйте `_authorizeUpgrade()` в UUPS
6. ✅ Используйте `safeIncreaseAllowance` вместо `approve`
7. ✅ Лимитируйте размеры входных массивов в конструкторах

**ОБЩИЙ ВЕРДИКТ**: OpenZeppelin безопасен, но требует понимания и правильного использования!
