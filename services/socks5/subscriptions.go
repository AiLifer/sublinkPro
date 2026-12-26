package socks5

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"sublink/models"
	"sublink/utils"
)

// MaterializeGatewayListenerLinks returns all expanded proxy nodes for a single encrypted listener.
func MaterializeGatewayListenerLinks(base Config, listenerID, nameTemplate string) ([]MaterializedNode, error) {
	listenerID = strings.ToLower(strings.TrimSpace(listenerID))
	listeners, err := LoadListeners(base)
	if err != nil {
		return nil, err
	}
	var target *ListenerSpec
	for i := range listeners {
		if listeners[i].ID == listenerID {
			target = &listeners[i]
			break
		}
	}
	if target == nil {
		return nil, errors.New("gateway listener was not found")
	}
	accounts, err := loadAccounts(base)
	if err != nil {
		return nil, err
	}
	profiles, err := profileMapForBase(base)
	if err != nil {
		return nil, err
	}
	nodes, err := MaterializeListenerNodes(base, *target, accounts, profiles, nameTemplate)
	if err != nil {
		return nil, err
	}
	return deduplicateMaterializedNames(nodes), nil
}

// MaterializeSubscriptionNodes expands (selected listeners × selected accounts) into
// ready-to-export proxy nodes for a GatewaySubscription.
func MaterializeSubscriptionNodes(base Config, listenerIDs, accountIDs []string, nameTemplate string) ([]MaterializedNode, error) {
	listeners, err := LoadListeners(base)
	if err != nil {
		return nil, err
	}
	accounts, err := loadAccounts(base)
	if err != nil {
		return nil, err
	}
	profiles, err := profileMapForBase(base)
	if err != nil {
		return nil, err
	}

	listenerFilter := toLowerSet(listenerIDs)
	accountFilter := toLowerSet(accountIDs)

	filteredAccounts := make([]Account, 0, len(accounts))
	for _, acc := range accounts {
		if !acc.Enabled {
			continue
		}
		if len(accountFilter) > 0 {
			if _, ok := accountFilter[acc.ID]; !ok {
				continue
			}
		}
		filteredAccounts = append(filteredAccounts, acc)
	}

	result := make([]MaterializedNode, 0, len(listeners)*len(filteredAccounts))
	var skippedErrs []error
	for _, spec := range listeners {
		if !spec.Enabled || !IsMihomoInboundProtocol(spec.Protocol) {
			continue
		}
		if len(listenerFilter) > 0 {
			if _, ok := listenerFilter[spec.ID]; !ok {
				continue
			}
		}
		nodes, matErr := MaterializeListenerNodes(base, spec, filteredAccounts, profiles, nameTemplate)
		if matErr != nil {
			skippedErrs = append(skippedErrs, fmt.Errorf("listener %q: %w", spec.ID, matErr))
			continue
		}
		result = append(result, nodes...)
	}
	if len(result) == 0 && len(skippedErrs) > 0 {
		return nil, errors.Join(skippedErrs...)
	}
	if len(skippedErrs) > 0 {
		utils.Warn("网关订阅展开跳过部分不可导出监听入口: %v", errors.Join(skippedErrs...))
	}
	return deduplicateMaterializedNames(result), nil
}

// MaterializeGatewaySubscription expands a persisted GatewaySubscription into nodes.
func MaterializeGatewaySubscription(base Config, sub models.GatewaySubscription) ([]MaterializedNode, error) {
	return MaterializeSubscriptionNodes(base, sub.ListenerIDList, sub.AccountIDList, sub.NodeNameTemplate)
}

func profileMapForBase(base Config) (map[string]RoutingProfile, error) {
	profiles, err := loadRoutingProfiles(base)
	if err != nil {
		return nil, err
	}
	mapped := make(map[string]RoutingProfile, len(profiles))
	for _, p := range profiles {
		mapped[p.ID] = p
	}
	return mapped, nil
}

func toLowerSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			set[v] = struct{}{}
		}
	}
	return set
}

func deduplicateMaterializedNames(nodes []MaterializedNode) []MaterializedNode {
	used := make(map[string]struct{}, len(nodes))
	for i := range nodes {
		baseName := nodes[i].Name
		if _, exists := used[baseName]; !exists {
			used[baseName] = struct{}{}
			continue
		}
		for n := 2; ; n++ {
			unique := fmt.Sprintf("%s (%d)", baseName, n)
			if _, exists := used[unique]; !exists {
				nodes[i].Name = unique
				nodes[i].Link = renameMaterializedLink(nodes[i].Link, unique)
				used[unique] = struct{}{}
				break
			}
		}
	}
	return nodes
}

func renameMaterializedLink(link, newName string) string {
	if link == "" || newName == "" {
		return link
	}
	if renamed := utils.RenameNodeLink(link, newName); renamed != "" && renamed != link {
		return renamed
	}
	if parsed, err := url.Parse(link); err == nil && parsed.Scheme != "" {
		parsed.Fragment = newName
		return parsed.String()
	}
	if idx := strings.IndexByte(link, '#'); idx >= 0 {
		return link[:idx] + "#" + url.PathEscape(newName)
	}
	return link + "#" + url.PathEscape(newName)
}
