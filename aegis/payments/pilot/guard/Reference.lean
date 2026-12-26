namespace PaymentGuard

-- Five established amounts in satoshis. There is no representation of missing evidence.
def status (i p c f d : Nat) : Nat :=
  if p + c > i then 4 else
  let fee := i - (p + c)
  (if fee ≤ f then 0 else 1) + (if p + fee ≤ d then 0 else 2)

end PaymentGuard
