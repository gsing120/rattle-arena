# Money transfer conservation

## Requires
- sender_balance is a non-negative integer in minor units (cents), sender_balance >= 0
- receiver_balance is a non-negative integer in minor units (cents), receiver_balance >= 0
- amount is a positive integer bounded by 1 <= amount <= 1_000_000_000
- sender_id and receiver_id are distinct non-empty strings
- effects: none

## Ensures
- on success, new_sender_balance + new_receiver_balance == sender_balance + receiver_balance
- on success, new_sender_balance == sender_balance - amount and new_sender_balance >= 0
- on success, new_receiver_balance == receiver_balance + amount
- invalid input (amount <= 0, amount > sender_balance, negative balances, or self-transfer) is rejected with default deny and balances remain unchanged

## Failure modes
- negative, zero, non-integer, or oversized amount is rejected without mutating either balance
- insufficient funds is rejected atomically with zero partial debit or credit

## Assumptions
- caller represents currency in integer minor units (cents), never IEEE 754 floating point
- single-ledger sequential execution; concurrency isolation is outside this boundary
