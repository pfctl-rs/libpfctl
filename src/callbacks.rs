use crate::{Pfctl, Result, SourceNode, State, StateFilter, Table, TableStats, check};
use libpfctl_sys as sys;
use std::any::Any;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

struct Callback<F> {
    function: F,
    panic: Option<Box<dyn Any + Send>>,
}

impl Pfctl {
    pub fn for_each_state<F>(&self, function: F) -> Result<()>
    where
        F: FnMut(&mut State) -> i32,
    {
        let mut callback = Callback {
            function,
            panic: None,
        };
        let result = unsafe {
            sys::pfctl_get_states_iter(
                Some(state_trampoline::<F>),
                (&mut callback as *mut Callback<F>).cast(),
            )
        };
        finish_callback(result, callback.panic)
    }

    pub fn for_each_filtered_state<F>(&self, filter: &mut StateFilter, function: F) -> Result<()>
    where
        F: FnMut(&mut State) -> i32,
    {
        let mut callback = Callback {
            function,
            panic: None,
        };
        let result = unsafe {
            sys::pfctl_get_filtered_states_iter(
                filter,
                Some(state_trampoline::<F>),
                (&mut callback as *mut Callback<F>).cast(),
            )
        };
        finish_callback(result, callback.panic)
    }

    pub fn filtered_states(&self, filter: &mut StateFilter) -> Result<Vec<State>> {
        let mut states = Vec::new();
        self.for_each_filtered_state(filter, |state| {
            states.push(*state);
            0
        })?;
        Ok(states)
    }

    pub fn for_each_source_node<F>(&self, function: F) -> Result<()>
    where
        F: FnMut(&mut SourceNode) -> i32,
    {
        let mut callback = Callback {
            function,
            panic: None,
        };
        let result = unsafe {
            sys::pfctl_get_srcnodes(
                self.handle.as_ptr(),
                Some(source_node_trampoline::<F>),
                (&mut callback as *mut Callback<F>).cast(),
            )
        };
        finish_callback(result, callback.panic)
    }

    pub fn source_nodes(&self) -> Result<Vec<SourceNode>> {
        let mut nodes = Vec::new();
        self.for_each_source_node(|node| {
            nodes.push(*node);
            0
        })?;
        Ok(nodes)
    }

    pub fn for_each_table_stats<F>(&self, filter: &Table, function: F) -> Result<()>
    where
        F: FnMut(&TableStats) -> i32,
    {
        let mut callback = Callback {
            function,
            panic: None,
        };
        let result = unsafe {
            sys::pfctl_get_tstats(
                self.handle.as_ptr(),
                filter,
                Some(table_stats_trampoline::<F>),
                (&mut callback as *mut Callback<F>).cast(),
            )
        };
        finish_callback(result, callback.panic)
    }

    pub fn table_stats(&self, filter: &Table) -> Result<Vec<TableStats>> {
        let mut stats = Vec::new();
        self.for_each_table_stats(filter, |table| {
            stats.push(*table);
            0
        })?;
        Ok(stats)
    }
}

unsafe extern "C" fn state_trampoline<F>(state: *mut State, argument: *mut c_void) -> i32
where
    F: FnMut(&mut State) -> i32,
{
    let callback = unsafe { &mut *argument.cast::<Callback<F>>() };
    run_callback(callback, unsafe { &mut *state })
}

unsafe extern "C" fn source_node_trampoline<F>(node: *mut SourceNode, argument: *mut c_void) -> i32
where
    F: FnMut(&mut SourceNode) -> i32,
{
    let callback = unsafe { &mut *argument.cast::<Callback<F>>() };
    run_callback(callback, unsafe { &mut *node })
}

unsafe extern "C" fn table_stats_trampoline<F>(
    stats: *const TableStats,
    argument: *mut c_void,
) -> i32
where
    F: FnMut(&TableStats) -> i32,
{
    let callback = unsafe { &mut *argument.cast::<Callback<F>>() };
    run_callback(callback, unsafe { &*stats })
}

fn run_callback<F, T>(callback: &mut Callback<F>, value: T) -> i32
where
    F: FnMut(T) -> i32,
{
    if callback.panic.is_some() {
        return -1;
    }
    match catch_unwind(AssertUnwindSafe(|| (callback.function)(value))) {
        Ok(result) => result,
        Err(panic) => {
            callback.panic = Some(panic);
            -1
        }
    }
}

fn finish_callback(result: i32, panic: Option<Box<dyn Any + Send>>) -> Result<()> {
    if let Some(panic) = panic {
        resume_unwind(panic);
    }
    check(result)
}
