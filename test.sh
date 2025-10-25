#!/bin/bash
# test_interactive.sh

# Create test cgroup
sudo mkdir -p /sys/fs/cgroup/test-sockops

# Start the eBPF program
echo "Starting eBPF accelerator..."
sudo ./target/release/k8s-sockops --cgroup /sys/fs/cgroup/test-sockops &
EBPF_PID=$!
sleep 2

echo ""
echo "=== eBPF program is running ==="
echo "Now open 2 more terminals and run:"
echo ""
echo "Terminal 2 (Server):"
echo "  nc -l 127.0.0.1 9999 & echo \$! | sudo tee /sys/fs/cgroup/test-sockops/cgroup.procs"
echo ""
echo "Terminal 3 (Client):"
echo "  nc 127.0.0.1 9999 & echo \$! | sudo tee /sys/fs/cgroup/test-sockops/cgroup.procs"
echo ""
echo "Terminal 4 (Monitor BPF logs):"
echo "  sudo cat /sys/kernel/debug/tracing/trace_pipe | grep bpf"
echo ""
echo "Type messages in Terminal 3, they should appear in Terminal 2"
echo "Check Terminal 4 for 'Connection:' and 'Redirected:' messages"
echo ""
echo "Press Ctrl+C when done to clean up..."

# Wait for Ctrl+C
trap "echo 'Cleaning up...'; sudo kill $EBPF_PID; sudo rmdir /sys/fs/cgroup/test-sockops 2>/dev/null; exit" INT
wait
