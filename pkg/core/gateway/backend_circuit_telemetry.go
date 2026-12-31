package gateway

import (
	"github.com/bhangun/iket/pkg/config"
)

// recordBackendCircuitTransition publishes only configured service/route
// dimensions and finite circuit states; destination URLs and backend errors
// are deliberately excluded.
func (g *Gateway) recordBackendCircuitTransition(route config.RouterConfig, from, to string, statusCode int) {
	if from == "" || to == "" || from == to {
		return
	}
	g.recordBackendObservation(route, "circuit_transition", from+"_to_"+to, statusCode, 0)
}
