package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sirupsen/logrus"
	"gopkg.in/natefinch/lumberjack.v2"
)

var (
	version = "0.4.4"
)

func setupLogging(logLevel, logFile string) {
	if logFile != "" {
		logFileRotator := &lumberjack.Logger{
			Filename:   logFile,
			MaxSize:    1, // megabytes
			MaxBackups: 3,
			MaxAge:     7, // days
			Compress:   false,
		}
		logrus.SetOutput(logFileRotator)
	} else {
		logrus.SetOutput(os.Stdout)
	}

	level, err := logrus.ParseLevel(logLevel)
	if err != nil {
		logrus.Warnf("Invalid log level '%s', using 'info'", logLevel)
		level = logrus.InfoLevel
	}
	logrus.SetLevel(level)
	logrus.SetFormatter(&logrus.TextFormatter{
		FullTimestamp: true,
	})
}

func main() {
	config, err := NewConfig()
	if err != nil {
		logrus.Fatalf("Failed to load config: %v", err)
		os.Exit(1)
	}

	setupLogging(config.LogLevel, config.LogFile)

	if config.ShowVer {
		logrus.Infof("UA-Mask version: %s", version)
		return
	}

	config.LogConfig(version)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	stats := NewStats()
	l3Mgr, l3Err := StartL3TCManager(config)
	if l3Err != nil {
		logrus.Errorf("[L3-TCX] Failed to attach eBPF L3 rewrite (UA rewrite continues): %v", l3Err)
	}
	if l3Mgr != nil {
		stats.SetL3StatusFn(l3Mgr.Status)
		defer func() {
			if err := l3Mgr.Close(); err != nil {
				logrus.Warnf("[L3-TCX] Failed to detach cleanly: %v", err)
			}
		}()

		if config.hasAnyL3Enabled() {
			hupCh := make(chan os.Signal, 1)
			signal.Notify(hupCh, syscall.SIGHUP)
			defer signal.Stop(hupCh)
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case <-hupCh:
						if err := l3Mgr.Reload(); err != nil {
							logrus.Warnf("[L3-TCX] SIGHUP reload warning: %v", err)
						}
					}
				}
			}()
		}
	}

	desyncMgr, desyncErr := StartDesyncManager(config)
	if desyncErr != nil {
		logrus.Errorf("[Desync] Failed to start TCP Desync (UA rewrite continues): %v", desyncErr)
		errMsg := desyncErr.Error()
		stats.SetDesyncStatusFn(func() string { return "error: " + errMsg })
	} else if desyncMgr != nil {
		stats.SetDesyncStatusFn(desyncMgr.Status)
		defer func() {
			if err := desyncMgr.Close(); err != nil {
				logrus.Warnf("[Desync] Failed to close cleanly: %v", err)
			}
		}()
	}

	stats.StartWriter("/tmp/UAmask.stats", 5*time.Second)

	uaCache, err := lru.New[string, string](config.CacheSize)
	if err != nil {
		logrus.Fatalf("Failed to create LRU cache: %v", err)
	}

	fwManager := NewFirewallSetManager(logrus.StandardLogger(), 10000, config)
	fwManager.Start()
	defer fwManager.Stop()
	handler := NewHTTPHandler(config, stats, uaCache, fwManager)

	server := NewServer(config, handler)

	if err := server.Run(ctx); err != nil {
		logrus.Fatalf("Server failed to run: %v", err)
	}
}
