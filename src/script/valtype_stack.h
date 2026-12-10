// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_SCRIPT_VALTYPE_STACK_H
#define BITCOIN_SCRIPT_VALTYPE_STACK_H

#include <script/biguint.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

using valtype = std::vector<unsigned char>;

/**
 * Script stack that tracks the total size of its values and the largest value
 * size it has held.
 *
 * Values are addressed by depth, where 0 is the top. Addressing a value that is
 * not there throws std::out_of_range. Callers check the stack depth first, so
 * this only turns a caller bug into a script failure.
 */
class ValtypeStack
{
public:
    ValtypeStack() = default;
    explicit ValtypeStack(std::span<const valtype> values);

    ValtypeStack(const ValtypeStack&) = delete;
    ValtypeStack& operator=(const ValtypeStack&) = delete;

    size_t size() const { return m_stack.size(); }
    // Values are read-only so size tracking cannot be bypassed.
    const valtype& Top(size_t depth = 0) const { return m_stack[Index(depth)]; }

    const std::vector<valtype>& GetStack() const { return m_stack; }
    size_t GetTotalSize() const { return m_total_size; }
    size_t GetMaxElementSize() const { return m_max_element_size; }

    // Push a copy of value, which may be a value on this stack.
    void push_back(const valtype& value);
    void push_back(valtype&& value);
    void pop_back()
    {
        valtype& top{m_stack[Index(0)]};
        m_total_size -= top.size();
        Recycle(std::move(top));
        m_stack.pop_back();
    }
    valtype PopValue();
    BigUint PopBigUint();

    /**
     * Empty value storage with capacity for the word padding of `size` bytes
     * (see biguint::WordPaddedCapacity), for a new value. Small storage is
     * reused from values this stack removed, so most new values do not
     * allocate. Spare storage is not a stack value and counts toward no limit.
     */
    valtype NewStorage(size_t size);
    // A new value holding a copy of bytes.
    valtype NewValue(std::span<const unsigned char> bytes);
    // A new value holding the minimal encoding of number; zero is the empty value.
    valtype NewScalar(uint64_t number);
    // Keep the storage of a value that is no longer needed for a later new
    // value. Storage of up to 32 bytes is kept. Callers recycle where values
    // are often small; a value that is not recycled is freed, which only costs
    // speed.
    void Recycle(valtype&& value);

    void Erase(size_t depth);
    // Move the count values from depth up to the top, keeping their order.
    void Roll(size_t depth, size_t count = 1);
    void Swap(size_t depth_a, size_t depth_b) { std::swap(m_stack[Index(depth_a)], m_stack[Index(depth_b)]); }

private:
    std::vector<valtype> m_stack;
    size_t m_total_size{0};
    // High-water mark; deliberately not reduced when values are removed.
    size_t m_max_element_size{0};
    // Spare storage of exactly 8 * (i + 1) bytes, up to SPARE_PER_SIZE each.
    static constexpr size_t SPARE_SIZES{4}, SPARE_PER_SIZE{32};
    std::array<std::array<valtype, SPARE_PER_SIZE>, SPARE_SIZES> m_spare;
    std::array<uint8_t, SPARE_SIZES> m_spare_count{};

    size_t Index(size_t depth) const
    {
        if (depth >= m_stack.size()) ThrowNoValue();
        return m_stack.size() - 1 - depth;
    }
    [[noreturn]] static void ThrowNoValue();
    void Append(valtype&& value);
};

#endif // BITCOIN_SCRIPT_VALTYPE_STACK_H
