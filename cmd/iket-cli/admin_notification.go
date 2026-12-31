package main

import (
	"fmt"
	"net/url"

	"github.com/spf13/cobra"
)

func initNotificationCmd(rootCmd *cobra.Command) {
	var (
		notificationEvent    string
		notificationProposal string
		notificationWebhook  string
		notificationSuccess  string
		notificationLimit    int
	)
	notificationCmd := &cobra.Command{
		Use:   "notification",
		Short: "Notification delivery history and replay",
	}

	deliveriesCmd := &cobra.Command{
		Use:   "deliveries",
		Short: "List notification delivery history",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/notifications/deliveries"
			path = appendQueryParam(path, "event", notificationEvent)
			path = appendQueryParam(path, "proposal_id", notificationProposal)
			path = appendQueryParam(path, "webhook", notificationWebhook)
			path = appendQueryParam(path, "success", notificationSuccess)
			resp, err := apiClient.Do("GET", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	deliveriesCmd.Flags().StringVar(&notificationEvent, "event", "", "Filter notification deliveries by event name")
	deliveriesCmd.Flags().StringVar(&notificationProposal, "proposal", "", "Filter notification deliveries by proposal id")
	deliveriesCmd.Flags().StringVar(&notificationWebhook, "webhook", "", "Filter notification deliveries by webhook name or URL")
	deliveriesCmd.Flags().StringVar(&notificationSuccess, "success", "", "Filter notification deliveries by success state: true or false")
	notificationCmd.AddCommand(deliveriesCmd)

	notificationCmd.AddCommand(&cobra.Command{
		Use:   "show [id]",
		Short: "Show a recorded notification delivery",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("GET", "/api/v1/notifications/deliveries/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	notificationCmd.AddCommand(&cobra.Command{
		Use:   "replay [id]",
		Short: "Replay a recorded notification delivery",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiClient.Do("POST", "/api/v1/notifications/deliveries/"+url.PathEscape(args[0])+"/replay", nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	})

	replayFailedCmd := &cobra.Command{
		Use:   "replay-failed",
		Short: "Replay failed notification deliveries, optionally filtered",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "/api/v1/notifications/deliveries/replay-failed"
			path = appendQueryParam(path, "event", notificationEvent)
			path = appendQueryParam(path, "proposal_id", notificationProposal)
			path = appendQueryParam(path, "webhook", notificationWebhook)
			if notificationLimit > 0 {
				path = appendQueryParam(path, "limit", fmt.Sprintf("%d", notificationLimit))
			}
			resp, err := apiClient.Do("POST", path, nil)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}
	replayFailedCmd.Flags().StringVar(&notificationEvent, "event", "", "Replay only failed deliveries for this event")
	replayFailedCmd.Flags().StringVar(&notificationProposal, "proposal", "", "Replay only failed deliveries for this proposal id")
	replayFailedCmd.Flags().StringVar(&notificationWebhook, "webhook", "", "Replay only failed deliveries for this webhook name or URL")
	replayFailedCmd.Flags().IntVar(&notificationLimit, "limit", 0, "Replay at most this many failed deliveries")
	notificationCmd.AddCommand(replayFailedCmd)

	rootCmd.AddCommand(notificationCmd)
}
