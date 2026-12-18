using System.Runtime.CompilerServices;

namespace BruceEDR.Tests;

/// <summary>
/// The suite runs hundreds of tests in parallel and several of them block threads (a hub stop waits, a companion test sleeps in a loop).
/// With the default thread pool the pool grows slowly, so a busy full run starved the timer and pipe work of the companion tests and they
/// failed on time limits that they meet in about a second alone (the Forwarder back-off and the hub's last-events tests, seen in the 3.10
/// gate and release builds). A higher minimum lets the pool hand out threads at once; it changes no product code.
/// </summary>
internal static class TestThreadPool
{
    [ModuleInitializer]
    internal static void Raise()
    {
        ThreadPool.GetMinThreads(out int worker, out int io);
        ThreadPool.SetMinThreads(Math.Max(worker, 128), Math.Max(io, 128));
    }
}
