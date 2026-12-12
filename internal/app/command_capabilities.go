package app

import "strings"

var agentEnvelopeCommands = commandNamesMatching(func(descriptor commandDescriptor) bool {
	return descriptor.agentEnvelope
})

var contractEnvelopeCommands = commandNamesMatching(func(descriptor commandDescriptor) bool {
	return descriptor.contractEnvelope
})

func agentEnvelopeCommandList() string {
	return envelopeCommandRoutes(agentEnvelopeCommands)
}

func isAgentEnvelopeCommand(command string) bool {
	for _, item := range agentEnvelopeCommands {
		if item == command {
			return true
		}
	}
	return false
}

func contractEnvelopeCommandList() string {
	return envelopeCommandRoutes(contractEnvelopeCommands)
}

func envelopeCommandRoutes(commands []string) string {
	routes := make([]string, len(commands))
	for i, command := range commands {
		routes[i] = commandRouteText(commandDescriptorByName[command].routeTokens)
	}
	return strings.Join(routes, ", ")
}
