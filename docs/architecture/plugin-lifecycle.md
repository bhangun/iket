# Plugin resource lifecycle

Iket keeps the `engine.PhasePlugin` contract focused on request execution. Plugins that own resources may optionally implement `Close() error`; this avoids forcing stateless plugins to add lifecycle boilerplate and preserves compatibility with existing plugins.

## Ownership

The runtime owns the plugin registry supplied through `runtime.Dependencies`. The registry owns instantiated plugin objects. Registered factories are definitions only and are never invoked as part of shutdown.

## Shutdown sequence

1. Close the gateway-wide admission gate so new proxy requests fail fast.
2. Stop accepting new HTTP connections and wait for active handlers.
3. Wait for admission leases as well, because upgraded/hijacked connections are not included in `http.Server.Shutdown`'s handler wait.
4. After successful drain, close instantiated plugins in deterministic plugin-name order.
5. Aggregate cleanup errors and return them to the runtime caller.

If the HTTP or admission drain times out, the runtime force-closes ordinary server connections and returns the drain error. It deliberately does not invoke plugin cleanup while in-flight work may still be using plugin-owned resources. Process termination remains the final cleanup boundary in that failure case.

## Registry guarantees

- `CloseAll` is idempotent, marks the registry closed before invoking callbacks, and makes concurrent callers wait for the same cleanup result.
- New plugin factories, registrations, and lazy instance creation are rejected after closure.
- Plugin callbacks execute outside the registry mutex to avoid deadlocks and long lock holds.
- Only already-instantiated plugins are closed; factory-only entries are untouched.
- Cleanup continues after an individual plugin returns an error; errors are joined with plugin names for diagnosis.

The upstream proxy plugin's `Close` implementation retires idle transport connections. Active requests must be drained first; `http.Transport.CloseIdleConnections` does not provide exact pool occupancy or a mechanism to forcibly terminate every active upgraded stream.

## Extension guidance

A plugin implementing `Close() error` must make cleanup idempotent and safe after partial initialization. It must not assume its `Initialize` method was called successfully unless construction guarantees that invariant. Background workers should use explicit cancellation and bounded joins rather than relying on process exit.
