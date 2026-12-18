// Copyright 2023 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sub

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/rodaine/table"
	"github.com/spf13/cobra"

	frpclient "github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/config"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	clientsdk "github.com/fatedier/frp/pkg/sdk/client"
)

var adminAPITimeout = 30 * time.Second

func init() {
	commands := []struct {
		name        string
		description string
		handler     func(*v1.ClientCommonConfig) error
	}{
		{"reload", "Hot-Reload frpc configuration", ReloadHandler},
		{"status", "Overview of all proxies status", StatusHandler},
		{"stop", "Stop the running frpc", StopHandler},
	}
	bondCmd := NewAdminCommand("bond [on|off]", "Show or switch quic datagram bonding (transport.quic.bond)", nil)
	bondCmd.Args = cobra.MaximumNArgs(1)
	bondCmd.Flags().DurationVar(&adminAPITimeout, "api-timeout", adminAPITimeout, "Timeout for admin API calls")
	bondRun := bondCmd.Run
	bondCmd.Run = func(cmd *cobra.Command, args []string) {
		bondArg = ""
		if len(args) == 1 {
			if args[0] != "on" && args[0] != "off" {
				fmt.Println("usage: frpc bond [on|off]")
				os.Exit(1)
			}
			bondArg = args[0]
		}
		bondRun(cmd, args)
	}
	rootCmd.AddCommand(bondCmd)

	for _, cmdConfig := range commands {
		cmd := NewAdminCommand(cmdConfig.name, cmdConfig.description, cmdConfig.handler)
		cmd.Flags().DurationVar(&adminAPITimeout, "api-timeout", adminAPITimeout, "Timeout for admin API calls")
		rootCmd.AddCommand(cmd)
	}
}

func NewAdminCommand(name, short string, handler func(*v1.ClientCommonConfig) error) *cobra.Command {
	return &cobra.Command{
		Use:   name,
		Short: short,
		Run: func(cmd *cobra.Command, args []string) {
			cfg, _, _, _, err := config.LoadClientConfig(cfgFile, strictConfigMode)
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			if cfg.WebServer.Port <= 0 {
				fmt.Println("web server port should be set if you want to use this feature")
				os.Exit(1)
			}

			if handler == nil {
				handler = BondHandler
			}
			if err := handler(cfg); err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
		},
	}
}

func ReloadHandler(clientCfg *v1.ClientCommonConfig) error {
	client := clientsdk.New(clientCfg.WebServer.Addr, clientCfg.WebServer.Port)
	client.SetAuth(clientCfg.WebServer.User, clientCfg.WebServer.Password)
	ctx, cancel := context.WithTimeout(context.Background(), adminAPITimeout)
	defer cancel()
	if err := client.Reload(ctx, strictConfigMode); err != nil {
		return err
	}
	fmt.Println("reload success")
	return nil
}

func StatusHandler(clientCfg *v1.ClientCommonConfig) error {
	client := clientsdk.New(clientCfg.WebServer.Addr, clientCfg.WebServer.Port)
	client.SetAuth(clientCfg.WebServer.User, clientCfg.WebServer.Password)
	ctx, cancel := context.WithTimeout(context.Background(), adminAPITimeout)
	defer cancel()
	res, err := client.GetAllProxyStatus(ctx)
	if err != nil {
		return err
	}

	fmt.Printf("Proxy Status...\n\n")
	for _, typ := range proxyTypes {
		arrs := res[string(typ)]
		if len(arrs) == 0 {
			continue
		}

		fmt.Println(strings.ToUpper(string(typ)))
		tbl := table.New("Name", "Status", "LocalAddr", "Plugin", "RemoteAddr", "Error")
		for _, ps := range arrs {
			tbl.AddRow(ps.Name, ps.Status, ps.LocalAddr, ps.Plugin, ps.RemoteAddr, ps.Err)
		}
		tbl.Print()
		fmt.Println("")
	}
	return nil
}

func StopHandler(clientCfg *v1.ClientCommonConfig) error {
	client := clientsdk.New(clientCfg.WebServer.Addr, clientCfg.WebServer.Port)
	client.SetAuth(clientCfg.WebServer.User, clientCfg.WebServer.Password)
	ctx, cancel := context.WithTimeout(context.Background(), adminAPITimeout)
	defer cancel()
	if err := client.Stop(ctx); err != nil {
		return err
	}
	fmt.Println("stop success")
	return nil
}

var bondArg string

// BondHandler shows the bond state, or switches it when bondArg is on/off.
func BondHandler(clientCfg *v1.ClientCommonConfig) error {
	client := clientsdk.New(clientCfg.WebServer.Addr, clientCfg.WebServer.Port)
	client.SetAuth(clientCfg.WebServer.User, clientCfg.WebServer.Password)
	ctx, cancel := context.WithTimeout(context.Background(), adminAPITimeout)
	defer cancel()
	var (
		raw string
		err error
	)
	if bondArg == "" {
		raw, err = client.GetBond(ctx)
	} else {
		raw, err = client.SetBond(ctx, bondArg == "on")
	}
	if err != nil {
		return err
	}
	var st frpclient.BondAPIResp
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return fmt.Errorf("unexpected response: %s", strings.TrimSpace(raw))
	}
	onoff := map[bool]string{true: "on", false: "off"}
	fmt.Printf("bonding switch: %s (configured: %v)\n", onoff[st.Enabled], st.Configured)
	if st.Session == nil {
		fmt.Println("no bonded session")
		return nil
	}
	s := st.Session
	fmt.Printf("bonding now: %v  reorder wait: %.0f ms  received: delivered %d, lost %d, late %d, timeouts %d\n",
		s.Bonding, s.ReorderWaitMs, s.Delivered, s.Lost, s.Late, s.Timeouts)
	fmt.Printf("send queue: %d  queue drops: %d  sent unbonded: %d\n\n", s.SendQueue, s.QueueDrops, s.Unbonded)
	tbl := table.New("Path", "Primary", "Tx alive", "Rx alive", "SRTT ms", "Queue", "Cap Mbit/s", "Loss %", "Deliv Mbit/s", "Cuts",
		"Tx pkts", "Tx MB", "Rx pkts", "Rx MB")
	for _, p := range s.Paths {
		capStr := "-"
		if p.CapMbps > 0 {
			capStr = fmt.Sprintf("%.1f", p.CapMbps)
		}
		tbl.AddRow(p.Label, p.Primary, p.TxAlive, p.RxAlive, fmt.Sprintf("%.0f", p.SRTTMs), p.Queue,
			capStr, fmt.Sprintf("%.1f", p.LossPct), fmt.Sprintf("%.1f", p.DeliveredMbps), p.Cuts,
			p.TxPackets, fmt.Sprintf("%.1f", float64(p.TxBytes)/1e6), p.RxPackets, fmt.Sprintf("%.1f", float64(p.RxBytes)/1e6))
	}
	tbl.Print()
	return nil
}
