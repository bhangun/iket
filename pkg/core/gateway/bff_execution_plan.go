package gateway

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"github.com/bhangun/iket/pkg/config"
)

func bffStepsHaveDependencies(steps []config.BFFStepConfig) bool {
	for _, step := range steps {
		if len(bffStepDependencies(step)) > 0 {
			return true
		}
	}
	return false
}

func bffStepDependencies(step config.BFFStepConfig) []string {
	dependencies, _, _ := bffStepDependencyBreakdown(step)
	return dependencies
}

func bffStepDependencyBreakdown(step config.BFFStepConfig) ([]string, []string, []string) {
	explicitDependencies := make([]string, 0, len(step.DependsOn))
	explicitSeen := make(map[string]struct{}, len(step.DependsOn))
	for _, dependency := range step.DependsOn {
		explicitDependencies = appendBFFDependency(explicitDependencies, explicitSeen, dependency)
	}

	inferredDependencies := make([]string, 0)
	inferredSeen := make(map[string]struct{})
	for _, template := range bffStepLocalTemplateValues(step) {
		for _, dependency := range bffStepTemplateReferences(template) {
			inferredDependencies = appendBFFDependency(inferredDependencies, inferredSeen, dependency)
		}
	}

	dependencies := make([]string, 0, len(explicitDependencies)+len(inferredDependencies))
	seen := make(map[string]struct{}, len(explicitDependencies)+len(inferredDependencies))
	for _, dependency := range explicitDependencies {
		dependencies = appendBFFDependency(dependencies, seen, dependency)
	}
	for _, dependency := range inferredDependencies {
		dependencies = appendBFFDependency(dependencies, seen, dependency)
	}
	return dependencies, explicitDependencies, inferredDependencies
}

func appendBFFDependency(dependencies []string, seen map[string]struct{}, name string) []string {
	name = strings.TrimSpace(name)
	if name == "" {
		return dependencies
	}
	if _, ok := seen[name]; ok {
		return dependencies
	}
	seen[name] = struct{}{}
	return append(dependencies, name)
}

func bffStepLocalTemplateValues(step config.BFFStepConfig) []string {
	values := []string{
		step.URL,
		step.When,
		step.CacheKey,
		step.Body,
	}
	values = appendBFFTemplateMapValues(values, step.Headers)
	values = appendBFFTemplateMapValues(values, step.QueryParams)
	values = appendBFFTemplateMapValues(values, step.WhenHeaders)
	values = appendBFFTemplateMapValues(values, step.WhenQueryParams)
	if step.Fallback != nil {
		values = append(values, step.Fallback.Body)
		values = appendBFFTemplateMapValues(values, step.Fallback.Headers)
	}
	return values
}

func appendBFFTemplateMapValues(values []string, source map[string]string) []string {
	keys := make([]string, 0, len(source))
	for key := range source {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values = append(values, source[key])
	}
	return values
}

func bffStepTemplateReferences(value string) []string {
	matches := transformTemplateRe.FindAllStringSubmatch(value, -1)
	if len(matches) == 0 {
		return nil
	}
	references := make([]string, 0, len(matches))
	for _, match := range matches {
		if len(match) < 2 {
			continue
		}
		token := strings.TrimSpace(match[1])
		if !strings.HasPrefix(token, "step.") {
			continue
		}
		remainder := strings.TrimPrefix(token, "step.")
		parts := strings.SplitN(remainder, ".", 2)
		if strings.TrimSpace(parts[0]) != "" {
			references = append(references, strings.TrimSpace(parts[0]))
		}
	}
	return references
}

func (g *Gateway) executeBFFStepsWithDependencies(ctx context.Context, r *http.Request, route config.RouterConfig) map[string]bffStepResult {
	results := make(map[string]bffStepResult, len(route.BFF.Steps))
	executions := make(map[string]*bffStepExecution, len(route.BFF.Steps))
	for _, step := range route.BFF.Steps {
		executions[step.Name] = &bffStepExecution{step: step, done: make(chan struct{})}
	}

	var mu sync.Mutex
	storeResult := func(name string, result bffStepResult) {
		mu.Lock()
		results[name] = result
		mu.Unlock()
	}

	var wg sync.WaitGroup
	for _, execution := range executions {
		execution := execution
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(execution.done)

			step := execution.step
			if result, ok := g.waitForBFFStepDependencies(ctx, r, route, step, executions, results, &mu); ok {
				storeResult(step.Name, result)
				return
			}
			previous := bffDependencyResults(step, results, &mu)
			storeResult(step.Name, g.executeBFFStep(ctx, r, route, step, previous))
		}()
	}
	wg.Wait()
	return results
}

func (g *Gateway) waitForBFFStepDependencies(ctx context.Context, r *http.Request, route config.RouterConfig, step config.BFFStepConfig, executions map[string]*bffStepExecution, results map[string]bffStepResult, mu *sync.Mutex) (bffStepResult, bool) {
	for _, dependency := range bffStepDependencies(step) {
		dependency = strings.TrimSpace(dependency)
		if dependency == "" {
			continue
		}
		if dependency == strings.TrimSpace(step.Name) {
			return g.syntheticBFFStepResult(r, route, step, func(result bffStepResult) bffStepResult {
				result.err = fmt.Errorf("BFF step cannot depend on itself")
				return result
			}), true
		}
		execution, ok := executions[dependency]
		if !ok {
			return g.syntheticBFFStepResult(r, route, step, func(result bffStepResult) bffStepResult {
				result.err = fmt.Errorf("BFF dependency %s was not found", dependency)
				return result
			}), true
		}
		select {
		case <-execution.done:
		case <-ctx.Done():
			return g.syntheticBFFStepResult(r, route, step, func(result bffStepResult) bffStepResult {
				result.err = ctx.Err()
				return result
			}), true
		}
	}

	for _, dependency := range bffStepDependencies(step) {
		dependency = strings.TrimSpace(dependency)
		if dependency == "" {
			continue
		}
		mu.Lock()
		dependencyResult := results[dependency]
		mu.Unlock()
		if dependencyResult.skipped {
			return g.syntheticBFFStepResult(r, route, step, func(result bffStepResult) bffStepResult {
				result.skipped = true
				return result
			}), true
		}
		if dependencyResult.err != nil || (dependencyResult.statusCode > 0 && !dependencyResult.successful) {
			return g.syntheticBFFStepResult(r, route, step, func(result bffStepResult) bffStepResult {
				result.err = fmt.Errorf("BFF dependency %s failed", dependency)
				return result
			}), true
		}
	}
	return bffStepResult{}, false
}

func bffDependencyResults(step config.BFFStepConfig, results map[string]bffStepResult, mu *sync.Mutex) map[string]bffStepResult {
	dependencies := bffStepDependencies(step)
	if len(dependencies) == 0 {
		return nil
	}
	previous := make(map[string]bffStepResult, len(dependencies))
	mu.Lock()
	defer mu.Unlock()
	for _, dependency := range dependencies {
		dependency = strings.TrimSpace(dependency)
		if dependency == "" {
			continue
		}
		if result, ok := results[dependency]; ok {
			previous[dependency] = result
		}
	}
	return previous
}
