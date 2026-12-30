//! Script semantics for the operators in a contract's methods (F-0199).
//!
//! The compiler lowers `<< >> & | ^ ~` to opcodes that work on the operand's
//! script-number BYTES, and Script numbers have no width limit. Rust's `i64`
//! operators do neither: `5 & 256` is 0 in Rust and aborts on chain. Rust does
//! not let a crate redefine them on `i64`, so [`crate::native_contract!`]
//! rewrites the operators of a contract into calls to this module. Contract
//! source does not change, and values stay `i64`.
//!
//! An operator can leave a stack item that `i64` cannot hold: bytes that are
//! not a minimal number (`1 >> 1` is the byte 00), or a number wider than 64
//! bits. Such an item is kept in a table, and the `i64` is a HANDLE to it, taken
//! from a band of numbers no contract uses. A handle does not leave a contract
//! method: builtin arguments, state and outputs are checked or converted.
//!
//! Everything here is for the macro's output, not for contract authors.

use crate::prelude::{bin2num_big, BigintBig};
use crate::sdk::anf_interpreter::{
    encode_script_num_big, script_num_bitwise_bytes, script_num_invert_bytes, script_num_shift_bytes,
};
use std::cell::RefCell;
use std::cmp::Ordering;

const HANDLE_BASE: i64 = -0x6b3f_9d21_c470_0000;
const HANDLE_BAND: i64 = 1 << 32;

#[derive(Clone)]
struct Item {
    bytes: Vec<u8>,
    /// `None` when the bytes are not a minimal number.
    n: Option<BigintBig>,
}

thread_local! {
    static ITEMS: RefCell<Vec<Item>> = const { RefCell::new(Vec::new()) };
    static SPENDS: RefCell<Vec<*const ()>> = const { RefCell::new(Vec::new()) };
}

fn in_band(v: i64) -> bool {
    (HANDLE_BASE..HANDLE_BASE + HANDLE_BAND).contains(&v)
}

fn reserved(v: i64) -> ! {
    panic!("runar: {v} is in the range the Script operators reserve; use a different number")
}

fn item(v: i64) -> Item {
    if in_band(v) {
        return ITEMS
            .with(|items| items.borrow().get((v - HANDLE_BASE) as usize).cloned())
            .unwrap_or_else(|| reserved(v));
    }
    let n = BigintBig::from(v);
    Item { bytes: encode_script_num_big(&n), n: Some(n) }
}

fn from_item(it: Item) -> i64 {
    if let Some(v) = it.n.as_ref().and_then(|n| i64::try_from(n).ok()) {
        if !in_band(v) {
            return v;
        }
    }
    ITEMS.with(|items| {
        let mut items = items.borrow_mut();
        assert!((items.len() as i64) < HANDLE_BAND, "runar: too many wide or non-minimal script numbers");
        items.push(it);
        HANDLE_BASE + (items.len() - 1) as i64
    })
}

fn from_number(n: BigintBig) -> Item {
    Item { bytes: encode_script_num_big(&n), n: Some(n) }
}

fn from_bytes(bytes: Vec<u8>) -> Item {
    let n = bin2num_big(&bytes);
    let minimal = encode_script_num_big(&n) == bytes;
    Item { bytes, n: minimal.then_some(n) }
}

/// The value a numeric opcode reads. It fails on bytes that are not a minimal
/// number, as those opcodes do.
fn number(it: Item) -> BigintBig {
    it.n.unwrap_or_else(|| {
        let hex: String = it.bytes.iter().map(|b| format!("{b:02x}")).collect();
        panic!("runar: non-minimally encoded script number {hex}: the script fails when it reads this value as a number")
    })
}

fn fit(n: BigintBig) -> i64 {
    match i64::try_from(&n) {
        Ok(v) if !in_band(v) => v,
        _ => panic!("runar: {n} does not fit i64 here; a Script number has no such limit, use BigintBig"),
    }
}

fn apply(op: &str, a: Item, b: Item) -> Item {
    let abort = |e: String| -> Vec<u8> { panic!("runar: {e}") };
    match op {
        "&" | "|" | "^" => return from_bytes(script_num_bitwise_bytes(op, &a.bytes, &b.bytes).unwrap_or_else(abort)),
        "<<" | ">>" => {
            let count = number(b);
            // A count past the operand's width clears every bit, however large.
            let count = if count > BigintBig::from(i64::MAX) { i64::MAX } else { i64::try_from(&count).unwrap_or(-1) };
            return from_bytes(script_num_shift_bytes(op, &a.bytes, count).unwrap_or_else(abort));
        }
        _ => {}
    }
    let (x, y) = (number(a), number(b));
    from_number(match op {
        "+" => x + y,
        "-" => x - y,
        "*" => x * y,
        "/" | "%" if y == BigintBig::from(0) => panic!("runar: division by zero"),
        "/" => x / y,
        "%" => x % y,
        _ => panic!("runar: unknown operator {op}"),
    })
}

/// A type the rewritten operators take.
pub trait ScriptOperand<Rhs = Self>: Sized {
    fn binary(self, op: &'static str, rhs: Rhs) -> Self;
}

pub trait ScriptUnary: Sized {
    fn negate(self) -> Self;
    fn invert(self) -> Self;
}

impl ScriptOperand for i64 {
    fn binary(self, op: &'static str, rhs: Self) -> Self {
        from_item(apply(op, item(self), item(rhs)))
    }
}

impl ScriptUnary for i64 {
    fn negate(self) -> Self {
        from_item(from_number(-number(item(self))))
    }
    fn invert(self) -> Self {
        from_item(from_bytes(script_num_invert_bytes(&item(self).bytes)))
    }
}

/// `BigintBig` holds every number but no handle, so a byte operator that leaves
/// a non-minimal item fails at once instead of when a later opcode reads it.
impl ScriptOperand for BigintBig {
    fn binary(self, op: &'static str, rhs: Self) -> Self {
        number(apply(op, from_number(self), from_number(rhs)))
    }
}

impl ScriptUnary for BigintBig {
    fn negate(self) -> Self {
        -self
    }
    fn invert(self) -> Self {
        number(from_bytes(script_num_invert_bytes(&encode_script_num_big(&self))))
    }
}

impl ScriptOperand for Vec<u8> {
    fn binary(self, op: &'static str, rhs: Self) -> Self {
        match op {
            "&" | "|" | "^" => script_num_bitwise_bytes(op, &self, &rhs).unwrap_or_else(|e| panic!("runar: {e}")),
            _ => panic!("runar: {op} on a ByteString"),
        }
    }
}

pub fn binary<A: ScriptOperand<B>, B>(op: &'static str, a: A, b: B) -> A {
    a.binary(op, b)
}

pub fn assign<A: ScriptOperand<B> + Clone, B>(op: &'static str, a: &mut A, b: B) {
    *a = a.clone().binary(op, b);
}

pub fn negate<A: ScriptUnary>(a: A) -> A {
    a.negate()
}

pub fn invert<A: ScriptUnary>(a: A) -> A {
    a.invert()
}

/// What a contract compares or passes to a builtin. Only an `i64` can be a
/// handle; a type without an impl is refused by rustc, not passed through.
pub trait ScriptValue {
    fn number(&self) -> Option<BigintBig> {
        None
    }
    fn into_argument(self) -> Self
    where
        Self: Sized,
    {
        self
    }
}

impl ScriptValue for i64 {
    fn number(&self) -> Option<BigintBig> {
        Some(number(item(*self)))
    }
    fn into_argument(self) -> Self {
        fit(number(item(self)))
    }
}
impl ScriptValue for bool {}
impl ScriptValue for str {}
impl ScriptValue for usize {}
impl ScriptValue for BigintBig {}
impl<T> ScriptValue for Vec<T> {}
impl<T> ScriptValue for [T] {}
impl<T, const N: usize> ScriptValue for [T; N] {}
impl<T: ScriptValue + ?Sized> ScriptValue for &T {
    fn number(&self) -> Option<BigintBig> {
        (**self).number()
    }
    fn into_argument(self) -> Self {
        // A builtin would read the handle itself through the reference.
        if let Some(n) = self.number() {
            fit(n);
        }
        self
    }
}

pub fn equal<A: PartialEq<B> + ScriptValue, B: ScriptValue>(a: &A, b: &B) -> bool {
    match (a.number(), b.number()) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

pub fn compare<A: PartialOrd + ScriptValue>(op: &'static str, a: &A, b: &A) -> bool {
    let order = match (a.number(), b.number()) {
        (Some(a), Some(b)) => a.partial_cmp(&b),
        _ => a.partial_cmp(b),
    };
    match op {
        "<" => order == Some(Ordering::Less),
        "<=" => matches!(order, Some(Ordering::Less | Ordering::Equal)),
        ">" => order == Some(Ordering::Greater),
        ">=" => matches!(order, Some(Ordering::Greater | Ordering::Equal)),
        _ => panic!("runar: unknown operator {op}"),
    }
}

/// An argument to a builtin, a cast or a range end. They read an `i64`, so a
/// number that does not fit is refused, and so is a non-minimal one.
pub fn argument<T: ScriptValue>(v: T) -> T {
    v.into_argument()
}

/// The number `num2bin` or `pack` takes: OP_NUM2BIN and OP_BIN2NUM accept a
/// non-minimal one.
pub fn num2bin_operand(v: impl std::borrow::Borrow<i64>) -> i64 {
    let v = *v.borrow();
    if in_band(v) { fit(bin2num_big(&item(v).bytes)) } else { v }
}

/// The bytes `v` occupies on the script stack.
pub fn stack_bytes(v: i64) -> Vec<u8> {
    item(v).bytes
}

/// A state field or an output value: written by OP_NUM2BIN, so the next spend
/// reads a minimal number.
pub trait ScriptState {
    fn each_integer(&mut self, _f: &mut dyn FnMut(&mut i64)) {}
}

impl ScriptState for i64 {
    fn each_integer(&mut self, f: &mut dyn FnMut(&mut i64)) {
        f(self)
    }
}
impl ScriptState for u8 {}
impl ScriptState for bool {}
impl ScriptState for BigintBig {}
impl<T: ScriptState> ScriptState for Vec<T> {
    fn each_integer(&mut self, f: &mut dyn FnMut(&mut i64)) {
        self.iter_mut().for_each(|v| v.each_integer(f))
    }
}
impl<T: ScriptState, const N: usize> ScriptState for [T; N] {
    fn each_integer(&mut self, f: &mut dyn FnMut(&mut i64)) {
        self.iter_mut().for_each(|v| v.each_integer(f))
    }
}

pub fn settle<T: ScriptState>(v: &mut T) {
    v.each_integer(&mut |n| *n = num2bin_operand(*n))
}

/// A running public method. The outermost one of a contract is a spend.
pub struct Spend {
    pub outermost: bool,
}

pub fn enter(contract: *const ()) -> Spend {
    SPENDS.with(|s| {
        let mut s = s.borrow_mut();
        let outermost = !s.contains(&contract);
        s.push(contract);
        Spend { outermost }
    })
}

impl Drop for Spend {
    fn drop(&mut self) {
        SPENDS.with(|s| s.borrow_mut().pop());
    }
}

/// Refuses a value a test put in the reserved band before a spend starts.
pub fn refuse_reserved<T: ScriptState>(v: &mut T) {
    v.each_integer(&mut |n| {
        if in_band(*n) {
            reserved(*n)
        }
    })
}
