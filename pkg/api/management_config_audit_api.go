package api

import (
 "fmt"
 "net/http"
 "sort"
 "strconv"
 "strings"
 "time"
)

const ( defaultConfigAuditLimit = 100; maxConfigAuditLimit = 1000 )

func verifyConfigurationAuditChain() (map[string]interface{}, error) {
	events, err := readConfigActivationAuditRaw()
	if err != nil {
		return nil, err
	}
	return verifyConfigurationAuditEvents(events)
}

func verifyConfigurationAuditEvents(events []configActivationAuditEvent) (map[string]interface{}, error) {
	previous := ""
	legacy := 0
	chained := false
	for i, event := range events {
		if event.EventHash == "" {
			// Legacy records are accepted only as a contiguous prefix. Allowing an
			// unhashed record after the chain starts would permit undetected insertion.
			if chained {
				return map[string]interface{}{"valid": false, "checked_events": i + 1, "invalid_event": i + 1, "reason": "legacy_event_after_chain_start", "legacy_events": legacy}, nil
			}
			legacy++
			calculated, hashErr := auditEventHash(event)
			if hashErr != nil {
				return nil, hashErr
			}
			previous = calculated
			continue
		}
		chained = true
		if event.PreviousEventHash != previous {
			return map[string]interface{}{"valid": false, "checked_events": i + 1, "invalid_event": i + 1, "reason": "previous_event_hash_mismatch", "legacy_events": legacy}, nil
		}
		calculated, hashErr := auditEventHash(event)
		if hashErr != nil {
			return nil, hashErr
		}
		if calculated != event.EventHash {
			return map[string]interface{}{"valid": false, "checked_events": i + 1, "invalid_event": i + 1, "reason": "event_hash_mismatch", "legacy_events": legacy}, nil
		}
		previous = event.EventHash
	}
	return map[string]interface{}{"valid": true, "checked_events": len(events), "legacy_events": legacy, "head_hash": previous}, nil
}

func (api *ManagementAPI) verifyConfigurationAudit(w http.ResponseWriter, r *http.Request) {
 result, err := verifyConfigurationAuditChain()
 if err != nil { api.writeManagedError(w, managedConfigError("Failed to verify configuration audit history", err), http.StatusInternalServerError); return }
 api.writeJSON(w, result)
}

func (api *ManagementAPI) listConfigurationAudit(w http.ResponseWriter,r *http.Request) {
 events,err:=readConfigActivationAudit()
 if err!=nil { api.writeManagedError(w,managedConfigError("Failed to read configuration audit history",err),http.StatusInternalServerError); return }
 filtered,err:=filterConfigActivationAudit(events,r.URL.Query())
 if err!=nil { api.writeManagedError(w,managedRequiredFieldError(err.Error()),http.StatusBadRequest); return }
 limit,offset,err:=parseConfigAuditPagination(r.URL.Query())
 if err!=nil { api.writeManagedError(w,managedRequiredFieldError(err.Error()),http.StatusBadRequest); return }
 total:=len(filtered)
 if offset>=total { filtered=[]configActivationAuditEvent{} } else { end:=offset+limit; if end>total {end=total}; filtered=filtered[offset:end] }
 api.writeJSON(w,map[string]interface{}{"events":filtered,"pagination":map[string]interface{}{"total":total,"limit":limit,"offset":offset}})
}

func readConfigActivationAudit() ([]configActivationAuditEvent, error) {
	events, err := readConfigActivationAuditRaw()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].OccurredAt.After(events[j].OccurredAt)
	})
	return events, nil
}

func filterConfigActivationAudit(events []configActivationAuditEvent,query map[string][]string)([]configActivationAuditEvent,error) {
 status:=strings.ToLower(strings.TrimSpace(firstQueryValue(query,"status"))); action:=strings.TrimSpace(firstQueryValue(query,"action")); revisionID:=strings.TrimSpace(firstQueryValue(query,"revision_id"))
 since,err:=parseAuditTime(firstQueryValue(query,"since"));if err!=nil{return nil,fmt.Errorf("invalid since timestamp: %w",err)}
 until,err:=parseAuditTime(firstQueryValue(query,"until"));if err!=nil{return nil,fmt.Errorf("invalid until timestamp: %w",err)}
 if !since.IsZero()&&!until.IsZero()&&since.After(until){return nil,fmt.Errorf("since must not be after until")}
 filtered:=make([]configActivationAuditEvent,0,len(events))
 for _,event:=range events {if status!=""&&!strings.EqualFold(event.Status,status){continue};if action!=""&&!strings.EqualFold(event.Action,action){continue};if revisionID!=""&&!strings.EqualFold(event.RevisionID,revisionID){continue};if !since.IsZero()&&event.OccurredAt.Before(since){continue};if !until.IsZero()&&event.OccurredAt.After(until){continue};filtered=append(filtered,event)}
 return filtered,nil
}
func firstQueryValue(query map[string][]string,key string)string{if len(query[key])==0{return ""};return query[key][0]}
func parseAuditTime(value string)(time.Time,error){value=strings.TrimSpace(value);if value==""{return time.Time{},nil};parsed,err:=time.Parse(time.RFC3339Nano,value);if err!=nil{return time.Time{},err};return parsed.UTC(),nil}
func parseConfigAuditPagination(query map[string][]string)(int,int,error){
 limit,offset:=defaultConfigAuditLimit,0
 if value:=strings.TrimSpace(firstQueryValue(query,"limit"));value!=""{parsed,err:=strconv.Atoi(value);if err!=nil||parsed<1||parsed>maxConfigAuditLimit{return 0,0,fmt.Errorf("limit must be between 1 and %d",maxConfigAuditLimit)};limit=parsed}
 if value:=strings.TrimSpace(firstQueryValue(query,"offset"));value!=""{parsed,err:=strconv.Atoi(value);if err!=nil||parsed<0{return 0,0,fmt.Errorf("offset must be zero or greater")};offset=parsed}
 return limit,offset,nil
}
