//! Scripts compiled once to QuickJS bytecode, so a run reads the bytecode instead of parsing the
//! source again. Every run still gets its own runtime and context: only the compiled form is
//! shared, never a value.

use std::sync::LazyLock;

use rquickjs::{CString, Ctx, Runtime, TypedArray, Value, qjs};

/// What QuickJS threw while compiling or running, or why it could not start.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct Thrown(String);

impl From<Thrown> for String {
    fn from(thrown: Thrown) -> String {
        thrown.0
    }
}

fn failed(err: impl std::fmt::Display) -> Thrown {
    Thrown(err.to_string())
}

/// QuickJS reads a memory limit of zero as none.
const NO_LIMIT: usize = 0;

/// The global-script bytecode of `source`, compiled within `memory_limit`.
#[allow(
    unsafe_code,
    reason = "rquickjs 0.14 has no safe call for compiling a script to bytecode"
)]
pub(super) fn compile(source: &str, memory_limit: usize) -> Result<Vec<u8>, Thrown> {
    let text = std::ffi::CString::new(source).map_err(failed)?;
    let runtime = Runtime::new().map_err(failed)?;
    runtime.set_memory_limit(memory_limit);
    let context = rquickjs::Context::full(&runtime).map_err(failed)?;
    context.with(|ctx| {
        let raw = ctx.as_raw().as_ptr();
        let flags = (qjs::JS_EVAL_TYPE_GLOBAL | qjs::JS_EVAL_FLAG_COMPILE_ONLY) as i32;
        // SAFETY: `text` is NUL-terminated and outlives the call; the result is owned here and
        // freed below, and the buffer QuickJS allocates is copied out before it is freed.
        unsafe {
            let function = qjs::JS_Eval(
                raw,
                text.as_ptr(),
                source.len() as _,
                c"eval_script".as_ptr(),
                flags,
            );
            if qjs::JS_IsException(function) {
                return Err(thrown(&ctx));
            }
            let mut size = 0;
            let buffer =
                qjs::JS_WriteObject(raw, &mut size, function, qjs::JS_WRITE_OBJ_BYTECODE as i32);
            qjs::JS_FreeValue(raw, function);
            if buffer.is_null() {
                return Err(thrown(&ctx));
            }
            let bytes = std::slice::from_raw_parts(buffer, size as usize).to_vec();
            qjs::js_free(raw, buffer.cast());
            Ok(bytes)
        }
    })
}

/// The part of QuickJS's message for a `return` outside any function.
const TOP_LEVEL_RETURN: &str = "return not in a function";

/// A module script's bytecode. A script that fails only for a top-level `return`, as scripts
/// written for Surge, Loon and Quantumult X do, is compiled again as the body of a function
/// called once, opened on the first line so that positions stay the script's own.
pub(super) fn compile_script(source: &str, memory_limit: usize) -> Result<Vec<u8>, Thrown> {
    match compile(source, memory_limit) {
        Err(err) if err.0.contains(TOP_LEVEL_RETURN) => {
            let body = format!("(function(){{{source}\n}})()");
            compile(&body, memory_limit)
        }
        done => done,
    }
}

/// Runs bytecode from [compile] as a global script of `ctx`.
#[allow(
    unsafe_code,
    reason = "rquickjs 0.14 has no safe call for running script bytecode"
)]
pub(super) fn run(ctx: &Ctx<'_>, bytes: &[u8]) -> Result<(), Thrown> {
    let raw = ctx.as_raw().as_ptr();
    // SAFETY: `bytes` came from [compile] in this process, built against the same QuickJS. The
    // function value is consumed by JS_EvalFunction, and its result is handed to a Value that
    // frees it.
    unsafe {
        let function = qjs::JS_ReadObject(
            raw,
            bytes.as_ptr(),
            bytes.len() as _,
            qjs::JS_READ_OBJ_BYTECODE as i32,
        );
        if qjs::JS_IsException(function) {
            return Err(thrown(ctx));
        }
        let result = qjs::JS_EvalFunction(raw, function);
        if qjs::JS_IsException(result) {
            return Err(thrown(ctx));
        }
        drop(Value::from_raw(ctx.clone(), result));
    }
    Ok(())
}

/// The bytes of a `Uint8Array`, none for a detached one.
#[allow(
    unsafe_code,
    reason = "rquickjs 0.14 has no safe call for copying a typed array out"
)]
pub(super) fn copy_bytes(array: &TypedArray<'_, u8>) -> Vec<u8> {
    // SAFETY: no JavaScript runs while the slice lives, which is only until it is copied.
    let bytes = unsafe { array.as_bytes() };
    bytes.map(<[u8]>::to_vec).unwrap_or_default()
}

/// The bytes of a script's string as QuickJS wrote them. `CString::as_str` takes them for UTF-8
/// unchecked, which those of a lone surrogate are not.
#[allow(
    unsafe_code,
    reason = "rquickjs 0.14 lends a string's bytes only as unchecked `str`"
)]
pub(super) fn string_bytes<'a>(text: &'a CString<'_>) -> &'a [u8] {
    // SAFETY: `text` owns `len` initialised bytes at `as_ptr`, unchanged until its drop frees
    // them with JS_FreeCString, which the borrow of `text` keeps the slice ahead of.
    unsafe { std::slice::from_raw_parts(text.as_ptr().cast(), text.len()) }
}

fn thrown(ctx: &Ctx<'_>) -> Thrown {
    let value = ctx.catch();
    Thrown(match value.as_exception() {
        Some(exception) => super::run::describe_exception(exception),
        None => format!("{value:?}"),
    })
}

/// The polyfill and prelude every run evaluates first, with the Quantumult X layer or without.
pub(super) fn prelude(quantumult: bool) -> Result<&'static [u8], Thrown> {
    fn built(layer: &str) -> Result<Vec<u8>, Thrown> {
        let parts = [super::run::POLYFILL, super::run::PRELUDE, layer];
        compile(&parts.join("\n"), NO_LIMIT)
    }
    static PLAIN: LazyLock<Result<Vec<u8>, Thrown>> = LazyLock::new(|| built(""));
    static QUANTUMULT: LazyLock<Result<Vec<u8>, Thrown>> =
        LazyLock::new(|| built(super::run::QUANTUMULT));
    let slot = if quantumult { &QUANTUMULT } else { &PLAIN };
    slot.as_deref().map_err(Clone::clone)
}
