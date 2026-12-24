// The Rust counterpart of toolchain.c: functions named tc_*, kept and not inlined, listed in a table.

#[repr(C)]
pub struct Node {
    value: i32,
    next: *const Node,
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_add(a: i32, b: i32) -> i32 {
    a.wrapping_add(b)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_sum_to(n: i32) -> i32 {
    let mut s = 0i32;
    for i in 1..=n {
        s = s.wrapping_add(i);
    }
    s
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_fib(n: u32) -> u32 {
    if n < 2 {
        n
    } else {
        tc_fib(n - 1).wrapping_add(tc_fib(n - 2))
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_gcd(mut a: i32, mut b: i32) -> i32 {
    while b != 0 {
        let t = a.wrapping_rem(b);
        a = b;
        b = t;
    }
    a
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_popcount(mut x: u32) -> u32 {
    let mut n = 0;
    while x != 0 {
        n += x & 1;
        x >>= 1;
    }
    n
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_clamp(v: i32, lo: i32, hi: i32) -> i32 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_switch(x: i32) -> i32 {
    match x {
        0 => 10,
        1 => 21,
        2 => 32,
        3 => 43,
        4 => 54,
        5 => 65,
        6 => 76,
        _ => -1,
    }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn tc_list_sum(mut n: *const Node) -> i32 {
    let mut s = 0i32;
    while !n.is_null() {
        s = s.wrapping_add((*n).value);
        n = (*n).next;
    }
    s
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn tc_strlen(s: *const u8) -> usize {
    let mut n = 0;
    while *s.add(n) != 0 {
        n += 1;
    }
    n
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn tc_dot(a: *const i32, b: *const i32, n: i32) -> i64 {
    let mut s = 0i64;
    for i in 0..n as usize {
        s += i64::from(*a.add(i)) * i64::from(*b.add(i));
    }
    s
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn tc_bubble(a: *mut i32, n: i32) {
    for i in 0..n {
        for j in 0..(n - i - 1).max(0) {
            if *a.add(j as usize) > *a.add(j as usize + 1) {
                std::ptr::swap(a.add(j as usize), a.add(j as usize + 1));
            }
        }
    }
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn tc_mean(a: *const f64, n: i32) -> f64 {
    let mut s = 0.0;
    for i in 0..n as usize {
        s += *a.add(i);
    }
    if n != 0 {
        s / f64::from(n)
    } else {
        0.0
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn tc_print_sum(n: i32) -> i32 {
    let s = tc_sum_to(n);
    println!("sum {s}");
    s
}

fn main() {
    let table: [*const (); 14] = [
        tc_add as *const (),
        tc_sum_to as *const (),
        tc_fib as *const (),
        tc_gcd as *const (),
        tc_popcount as *const (),
        tc_clamp as *const (),
        tc_switch as *const (),
        tc_list_sum as *const (),
        tc_strlen as *const (),
        tc_dot as *const (),
        tc_bubble as *const (),
        tc_mean as *const (),
        tc_lerp as *const (),
        tc_print_sum as *const (),
    ];
    std::hint::black_box(&table);
    std::process::exit(tc_print_sum(3));
}
