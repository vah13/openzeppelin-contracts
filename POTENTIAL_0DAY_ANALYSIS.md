# 🔴 ПОТЕНЦИАЛЬНЫЙ 0-DAY: ERC2771Context + Multicall CONTEXT CORRUPTION

## ПРОБЛЕМА

### WARNING в коде (ERC2771Context.sol:17-19):
```
WARNING: The usage of `delegatecall` in this contract is dangerous and may result in context corruption.
Any forwarded request to this contract triggering a `delegatecall` to itself will result in an invalid {_msgSender} recovery.
```

## ЧТО ПРОИСХОДИТ:

### ERC2771Context._msgSender() (строка 55-65):
```solidity
function _msgSender() internal view virtual override returns (address) {
    uint256 calldataLength = msg.data.length;
    uint256 contextSuffixLength = _contextSuffixLength(); // = 20
    if (calldataLength >= contextSuffixLength && isTrustedForwarder(msg.sender)) {
        // Извлекаем последние 20 байтов как sender address
        return address(bytes20(msg.data[calldataLength - contextSuffixLength:]));
    } else {
        return super._msgSender();
    }
}
```

### Multicall.multicall() (Multicall.sol:26-36):
```solidity
function multicall(bytes[] calldata data) public virtual returns (bytes[] memory results) {
    bytes memory context = msg.sender == _msgSender()
        ? new bytes(0)
        : msg.data[msg.data.length - _contextSuffixLength():]; // ← Сохраняет suffix

    results = new bytes[](data.length);
    for (uint256 i = 0; i < data.length; i++) {
        // ← Добавляет context обратно к каждому subcall
        results[i] = Address.functionDelegateCall(address(this), bytes.concat(data[i], context));
    }
    return results;
}
```

## АНАЛИЗ:

### Сценарий 1: Правильная работа
```
1. TrustedForwarder вызывает contract.multicall([call1, call2])
2. msg.data = multicall_selector + [call1, call2] + ALICE_ADDRESS (последние 20 байт)
3. Multicall извлекает context = ALICE_ADDRESS
4. Для каждого call делает delegatecall(call + ALICE_ADDRESS)
5. В delegatecall, _msgSender() читает последние 20 байт = ALICE_ADDRESS ✅
```

Это ДОЛЖНО работать корректно.

### Сценарий 2: Что если атака?

**Вопрос 1**: Что если злоумышленник передает malicious call data который содержит fake address в конце?

```solidity
// Атака:
bytes[] memory calls = new bytes[](1);
// call = withdraw_selector + params + ATTACKER_ADDRESS_PADDED
calls[0] = abi.encodePacked(
    this.withdraw.selector,
    abi.encode(victim),
    bytes20(attacker) // ← Fake address в конце!
);

multicall(calls); // Вызывается через trusted forwarder от Alice
```

Что происходит:
1. msg.data = multicall(...calls...) + ALICE (от forwarder)
2. context = ALICE
3. delegatecall(call[0] + ALICE)
4. delegatecall msg.data = withdraw_selector + params + ATTACKER + ALICE
5. _msgSender() читает последние 20 байт = ALICE ✅

НЕ работает - всегда читает настоящий Alice.

**Вопрос 2**: Что если msg.data.length меняется в delegatecall?

В delegatecall:
- msg.sender = СОХРАНЯЕТСЯ (trusted forwarder)
- msg.data = НОВЫЙ (call[i] + context)

```solidity
// Оригинальный call:
msg.sender = TrustedForwarder
msg.data = multicall(...) + ALICE (длина X)

// В delegatecall:
msg.sender = TrustedForwarder (тот же!)
msg.data = withdraw(...) + ALICE (длина Y, где Y != X)

// _msgSender() проверяет:
if (msg.data.length >= 20 && isTrustedForwarder(msg.sender)) {
    return address(bytes20(msg.data[msg.data.length - 20:])); // ✅ Читает ALICE
}
```

Похоже работает корректно...

## ДРУГАЯ ПРОБЛЕМА: Что если call[i] КОРОТКИЙ?

```solidity
bytes[] memory calls = new bytes[](1);
calls[0] = abi.encodePacked(uint32(0x12345678)); // Только 4 байта!

multicall(calls); // Через trusted forwarder от Alice
```

Что происходит:
1. context = ALICE (20 байт)
2. delegatecall(0x12345678 + ALICE)
3. msg.data = 0x12345678 + ALICE (24 байта total)
4. Нет такого function selector = 0x12345678!
5. Fallback или revert

НЕ уязвимость.

## ВЫВОД

**Multicall + ERC2771Context ЗАЩИЩЕН** в OpenZeppelin v5.5.0:
- Multicall ПРАВИЛЬНО сохраняет и добавляет context
- delegatecall сохраняет msg.sender = trustedForwarder
- _msgSender() корректно извлекает address из последних 20 байт

**WARNING в коде НЕАКТУАЛЕН** для текущей реализации или относится к НЕПРАВИЛЬНОМУ использованию разработчиками.

---

## СТАТУС: НЕ 0-DAY

Эта комбинация ПРАВИЛЬНО реализована в OpenZeppelin.
