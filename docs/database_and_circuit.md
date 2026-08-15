# 数据库与布尔电路格式

## 数据库

每行是一条记录：

```text
<key-bit-string> <value-bit-string>
```

当前实现把数据库形状公开为 `(key_bit_length, value_bit_length)`。key 和 value
都必须是非空 01 bit 串；所有 key 使用固定的 `key_bit_length`，所有 value 使用
固定的 `value_bit_length`，这两个长度可以不同。同一个 key 只能对应一个 value，
因此不能重复。布尔电路输入为 `key || value`，所以输入线数量必须等于
`key_bit_length + value_bit_length`。

命令行入口要求先给出这两个长度，再给出数据库文件。读入数据库时会逐条核对
实际字段长度，不会仅根据第一条记录推导长度。

## 布尔电路

第一项是层数。每层先写门数量，随后每个门写四个整数：

```text
<gate-id> <gate-type> <left-child> <right-child>
```

门类型与 Full-MARTEN 测试文件一致：1 为 AND，2 为 OR，3 为 NOT，4 为
INPUT。非输入门引用前一层的门位置。NOT 只读取 `left-child`，忽略测试文件
第四列中的占位值。最后一层必须只有一个输出门。

`source/circuit.cpp` 同时实现直接布尔求值和三种集合电路转换：ZD23 Trans、
Marten Trans-M、Marten Trans-G。
