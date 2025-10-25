#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{
        BPF_ANY, BPF_NOEXIST, 
        BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB,
        BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB,
    },
    macros::{map, sk_msg, sock_ops},
    maps::{HashMap, SockHash},
    programs::{SkMsgContext, SockOpsContext},
    helpers::{bpf_sock_hash_update, bpf_msg_redirect_hash},
};
use aya_log_ebpf::info;
use k8s_sockops_common::SockKey;

const AF_INET: u32 = 2;

#[map]
static mut SOCK_OPS_MAP: SockHash<SockKey> = SockHash::with_max_entries(10240, 0);

#[map]
static mut CONN_STATS: HashMap<SockKey, u64> = HashMap::with_max_entries(10240, 0);

#[inline(always)]
fn ntohl(val: u32) -> u32 {
    u32::from_be(val)
}

#[sock_ops]
pub fn sockops_handler(ctx: SockOpsContext) -> u32 {
    match try_sockops_handler(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sockops_handler(ctx: SockOpsContext) -> Result<u32, u32> {
    let op = unsafe { (*ctx.ops).op };
    let family = unsafe { (*ctx.ops).family };

    if family != AF_INET {
        return Ok(0);
    }

    match op {
        BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB | BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB => {
            let ops = unsafe { &*ctx.ops };
            
            let src_ip = ops.local_ip4;
            let dst_ip = ops.remote_ip4;
            let src_port = ops.local_port;
            let dst_port = ops.remote_port;

            let mut key = SockKey {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                family: AF_INET,
            };

            unsafe {
                // Use &raw mut instead of &mut for static mut
                let ret = bpf_sock_hash_update(
                    ctx.ops,
                    &raw mut SOCK_OPS_MAP as *mut _,
                    &mut key as *mut _ as *mut _,
                    BPF_NOEXIST as u64,
                );

                if ret != 0 {
                    let _ = bpf_sock_hash_update(
                        ctx.ops,
                        &raw mut SOCK_OPS_MAP as *mut _,
                        &mut key as *mut _ as *mut _,
                        BPF_ANY as u64,
                    );
                }

                // Use &raw mut for accessing the map
                let counter: u64 = 1;
                let conn_stats_ptr = &raw mut CONN_STATS;
                let _ = (*conn_stats_ptr).insert(&key, &counter, BPF_ANY.into());
            }

            info!(
                &ctx,
                "Connection: {}:{} -> {}:{}",
                src_ip,
                ntohl(src_port),
                dst_ip,
                ntohl(dst_port)
            );
        }
        _ => {}
    }

    Ok(0)
}

#[sk_msg]
pub fn sk_msg_handler(ctx: SkMsgContext) -> u32 {
    match try_sk_msg_handler(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sk_msg_handler(ctx: SkMsgContext) -> Result<u32, u32> {
    let msg = unsafe { &*ctx.msg };
    let family = msg.family;

    if family != AF_INET {
        return Ok(1);
    }

    let src_ip = msg.local_ip4;
    let dst_ip = msg.remote_ip4;
    let src_port = msg.local_port;
    let dst_port = msg.remote_port;

    let mut key = SockKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        family: AF_INET,
    };

    unsafe {
        // Use &raw mut for static mut
        let ret = bpf_msg_redirect_hash(
            ctx.msg,
            &raw mut SOCK_OPS_MAP as *mut _,
            &mut key as *mut _ as *mut _,
            0,
        );

        if ret == 0 {
            // Use &raw mut for accessing the map
            let conn_stats_ptr = &raw mut CONN_STATS;
            if let Some(count) = (*conn_stats_ptr).get_ptr_mut(&key) {
                *count += 1;
            }
            
            info!(
                &ctx,
                "Redirected: {}:{} -> {}:{}",
                src_ip,
                ntohl(src_port),
                dst_ip,
                ntohl(dst_port)
            );
            
            Ok(0)
        } else {
            Ok(1)
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
