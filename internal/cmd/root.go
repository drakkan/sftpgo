// Copyright (C) 2019 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

// Package cmd provides Command Line Interface support
package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/logger"
	"github.com/drakkan/sftpgo/v2/internal/version"
)

const (
	configDirFlag              = "config-dir"
	configDirKey               = "config_dir"
	configFileFlag             = "config-file"
	configFileKey              = "config_file"
	logFilePathFlag            = "log-file-path"
	logFilePathKey             = "log_file_path"
	logMaxSizeFlag             = "log-max-size"
	logMaxSizeKey              = "log_max_size"
	logMaxBackupFlag           = "log-max-backups"
	logMaxBackupKey            = "log_max_backups"
	logMaxAgeFlag              = "log-max-age"
	logMaxAgeKey               = "log_max_age"
	logCompressFlag            = "log-compress"
	logCompressKey             = "log_compress"
	logLevelFlag               = "log-level"
	logLevelKey                = "log_level"
	logUTCTimeFlag             = "log-utc-time"
	logUTCTimeKey              = "log_utc_time"
	loadDataFromFlag           = "loaddata-from"
	loadDataFromKey            = "loaddata_from"
	loadDataModeFlag           = "loaddata-mode"
	loadDataModeKey            = "loaddata_mode"
	loadDataQuotaScanFlag      = "loaddata-scan"
	loadDataQuotaScanKey       = "loaddata_scan"
	loadDataCleanFlag          = "loaddata-clean"
	loadDataCleanKey           = "loaddata_clean"
	loadDataFailOnErrorFlag    = "loaddata-fail-on-error"
	loadDataFailOnErrorKey     = "loaddata_fail_on_error"
	graceTimeFlag              = "grace-time"
	graceTimeKey               = "grace_time"
	defaultConfigDir           = "."
	defaultConfigFile          = ""
	defaultLogFile             = "sftpgo.log"
	defaultLogMaxSize          = 10
	defaultLogMaxBackup        = 5
	defaultLogMaxAge           = 28
	defaultLogCompress         = false
	defaultLogLevel            = "debug"
	defaultLogUTCTime          = false
	defaultLoadDataFrom        = ""
	defaultLoadDataMode        = 1
	defaultLoadDataQuotaScan   = 0
	defaultLoadDataClean       = false
	defaultLoadDataFailOnError = false
	defaultGraceTime           = 0
)

var (
	configDir           string
	configFile          string
	logFilePath         string
	logMaxSize          int
	logMaxBackups       int
	logMaxAge           int
	logCompress         bool
	logLevel            string
	logUTCTime          bool
	loadDataFrom        string
	loadDataMode        int
	loadDataQuotaScan   int
	loadDataClean       bool
	loadDataFailOnError bool
	graceTime           int
	// used if awscontainer build tag is enabled
	disableAWSInstallationCode bool

	rootCmd = &cobra.Command{
		Use:   "sftpgo",
		Short: "Full-featured and highly configurable file transfer server",
	}
)

func init() {
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.Flags().BoolP("version", "v", false, "")
	rootCmd.Version = version.GetAsString()
	rootCmd.SetVersionTemplate(`{{printf "SFTPGo "}}{{printf "%s" .Version}}
`)
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func addConfigFlags(cmd *cobra.Command) {
	viper.SetDefault(configDirKey, defaultConfigDir)
	_ = viper.BindEnv(configDirKey, "SFTPGO_CONFIG_DIR") // err is not nil only if the key to bind is missing
	cmd.Flags().StringVarP(&configDir, configDirFlag, "c", viper.GetString(configDirKey),
		`Location of the config dir. This directory
is used as the base for files with a relative
path, e.g. the private keys for the SFTP
server or the database file if you use a
file-based data provider.
The configuration file, if not explicitly set,
is looked for in this dir. We support reading
from JSON, TOML, YAML, HCL, envfile and Java
properties config files. The default config
file name is "sftpgo" and therefore
"sftpgo.json", "sftpgo.yaml" and so on are
searched.
This flag can be set using SFTPGO_CONFIG_DIR
env var too.`)
	_ = viper.BindPFlag(configDirKey, cmd.Flags().Lookup(configDirFlag))

	viper.SetDefault(configFileKey, defaultConfigFile)
	_ = viper.BindEnv(configFileKey, "SFTPGO_CONFIG_FILE")
	cmd.Flags().StringVar(&configFile, configFileFlag, viper.GetString(configFileKey),
		`Path to SFTPGo configuration file.
This flag explicitly defines the path, name
and extension of the config file. If must be
an absolute path or a path relative to the
configuration directory. The specified file
name must have a supported extension (JSON,
YAML, TOML, HCL or Java properties).
This flag can be set using SFTPGO_CONFIG_FILE
env var too.`)
	_ = viper.BindPFlag(configFileKey, cmd.Flags().Lookup(configFileFlag))
}

func addBaseLoadDataFlags(cmd *cobra.Command) {
	viper.SetDefault(loadDataFromKey, defaultLoadDataFrom)
	_ = viper.BindEnv(loadDataFromKey, "SFTPGO_LOADDATA_FROM")
	cmd.Flags().StringVar(&loadDataFrom, loadDataFromFlag, viper.GetString(loadDataFromKey),
		`Load users and folders from this file.
The file must be specified as absolute path
and it must contain a backup obtained using
the "dumpdata" REST API or compatible content.
This flag can be set using SFTPGO_LOADDATA_FROM
env var too.
`)
	_ = viper.BindPFlag(loadDataFromKey, cmd.Flags().Lookup(loadDataFromFlag))

	viper.SetDefault(loadDataModeKey, defaultLoadDataMode)
	_ = viper.BindEnv(loadDataModeKey, "SFTPGO_LOADDATA_MODE")
	cmd.Flags().IntVar(&loadDataMode, loadDataModeFlag, viper.GetInt(loadDataModeKey),
		`Restore mode for data to load:
  0 - new users are added, existing users are
      updated
  1 - New users are added, existing users are
	  not modified
This flag can be set using SFTPGO_LOADDATA_MODE
env var too.
`)
	_ = viper.BindPFlag(loadDataModeKey, cmd.Flags().Lookup(loadDataModeFlag))

	viper.SetDefault(loadDataCleanKey, defaultLoadDataClean)
	_ = viper.BindEnv(loadDataCleanKey, "SFTPGO_LOADDATA_CLEAN")
	cmd.Flags().BoolVar(&loadDataClean, loadDataCleanFlag, viper.GetBool(loadDataCleanKey),
		`Determine if the loaddata-from file should
be removed after a successful load. This flag
can be set using SFTPGO_LOADDATA_CLEAN env var
too. (default "false")
`)
	_ = viper.BindPFlag(loadDataCleanKey, cmd.Flags().Lookup(loadDataCleanFlag))
}

func addServeLoadDataFlags(cmd *cobra.Command) {
	addBaseLoadDataFlags(cmd)

	viper.SetDefault(loadDataQuotaScanKey, defaultLoadDataQuotaScan)
	_ = viper.BindEnv(loadDataQuotaScanKey, "SFTPGO_LOADDATA_QUOTA_SCAN")
	cmd.Flags().IntVar(&loadDataQuotaScan, loadDataQuotaScanFlag, viper.GetInt(loadDataQuotaScanKey),
		`Quota scan mode after data load:
  0 - no quota scan
  1 - scan quota
  2 - scan quota if the user has quota restrictions
This flag can be set using SFTPGO_LOADDATA_QUOTA_SCAN
env var too.
(default 0)`)
	_ = viper.BindPFlag(loadDataQuotaScanKey, cmd.Flags().Lookup(loadDataQuotaScanFlag))

	viper.SetDefault(loadDataFailOnErrorKey, defaultLoadDataFailOnError)
	_ = viper.BindEnv(loadDataFailOnErrorKey, "SFTPGO_LOADDATA_FAIL_ON_ERROR")
	cmd.Flags().BoolVar(&loadDataFailOnError, loadDataFailOnErrorFlag, viper.GetBool(loadDataFailOnErrorKey),
		`Exit with an error if the loaddata-from file
cannot be loaded, a missing file included.
This flag can be set using
SFTPGO_LOADDATA_FAIL_ON_ERROR env var too.
(default false)`)
	_ = viper.BindPFlag(loadDataFailOnErrorKey, cmd.Flags().Lookup(loadDataFailOnErrorFlag))
}

func addServeFlags(cmd *cobra.Command) {
	addConfigFlags(cmd)

	viper.SetDefault(logFilePathKey, defaultLogFile)
	_ = viper.BindEnv(logFilePathKey, "SFTPGO_LOG_FILE_PATH")
	cmd.Flags().StringVarP(&logFilePath, logFilePathFlag, "l", viper.GetString(logFilePathKey),
		`Location for the log file. Leave empty to write
logs to the standard output. This flag can be
set using SFTPGO_LOG_FILE_PATH env var too.
`)
	_ = viper.BindPFlag(logFilePathKey, cmd.Flags().Lookup(logFilePathFlag))

	viper.SetDefault(logMaxSizeKey, defaultLogMaxSize)
	_ = viper.BindEnv(logMaxSizeKey, "SFTPGO_LOG_MAX_SIZE")
	cmd.Flags().IntVarP(&logMaxSize, logMaxSizeFlag, "s", viper.GetInt(logMaxSizeKey),
		`Maximum size in megabytes of the log file
before it gets rotated. This flag can be set
using SFTPGO_LOG_MAX_SIZE env var too. It is
unused if log-file-path is empty.
`)
	_ = viper.BindPFlag(logMaxSizeKey, cmd.Flags().Lookup(logMaxSizeFlag))

	viper.SetDefault(logMaxBackupKey, defaultLogMaxBackup)
	_ = viper.BindEnv(logMaxBackupKey, "SFTPGO_LOG_MAX_BACKUPS")
	cmd.Flags().IntVarP(&logMaxBackups, "log-max-backups", "b", viper.GetInt(logMaxBackupKey),
		`Maximum number of old log files to retain.
This flag can be set using SFTPGO_LOG_MAX_BACKUPS
env var too. It is unused if log-file-path is
empty.`)
	_ = viper.BindPFlag(logMaxBackupKey, cmd.Flags().Lookup(logMaxBackupFlag))

	viper.SetDefault(logMaxAgeKey, defaultLogMaxAge)
	_ = viper.BindEnv(logMaxAgeKey, "SFTPGO_LOG_MAX_AGE")
	cmd.Flags().IntVarP(&logMaxAge, "log-max-age", "a", viper.GetInt(logMaxAgeKey),
		`Maximum number of days to retain old log files.
This flag can be set using SFTPGO_LOG_MAX_AGE env
var too. It is unused if log-file-path is empty.
`)
	_ = viper.BindPFlag(logMaxAgeKey, cmd.Flags().Lookup(logMaxAgeFlag))

	viper.SetDefault(logCompressKey, defaultLogCompress)
	_ = viper.BindEnv(logCompressKey, "SFTPGO_LOG_COMPRESS")
	cmd.Flags().BoolVarP(&logCompress, logCompressFlag, "z", viper.GetBool(logCompressKey),
		`Determine if the rotated log files
should be compressed using gzip. This flag can
be set using SFTPGO_LOG_COMPRESS env var too.
It is unused if log-file-path is empty.
`)
	_ = viper.BindPFlag(logCompressKey, cmd.Flags().Lookup(logCompressFlag))

	viper.SetDefault(logLevelKey, defaultLogLevel)
	_ = viper.BindEnv(logLevelKey, "SFTPGO_LOG_LEVEL")
	cmd.Flags().StringVar(&logLevel, logLevelFlag, viper.GetString(logLevelKey),
		`Set the log level. Supported values:

debug, info, warn, error.

This flag can be set
using SFTPGO_LOG_LEVEL env var too.
`)
	_ = viper.BindPFlag(logLevelKey, cmd.Flags().Lookup(logLevelFlag))

	viper.SetDefault(logUTCTimeKey, defaultLogUTCTime)
	_ = viper.BindEnv(logUTCTimeKey, "SFTPGO_LOG_UTC_TIME")
	cmd.Flags().BoolVar(&logUTCTime, logUTCTimeFlag, viper.GetBool(logUTCTimeKey),
		`Use UTC time for logging. This flag can be set
using SFTPGO_LOG_UTC_TIME env var too.
`)
	_ = viper.BindPFlag(logUTCTimeKey, cmd.Flags().Lookup(logUTCTimeFlag))

	viper.SetDefault(graceTimeKey, defaultGraceTime)
	_ = viper.BindEnv(graceTimeKey, "SFTPGO_GRACE_TIME")
	cmd.Flags().IntVar(&graceTime, graceTimeFlag, viper.GetInt(graceTimeKey),
		`Graceful shutdown is an option to initiate a
shutdown without abrupt cancellation of the
currently ongoing client-initiated transfer
sessions.
This grace time defines the number of seconds
allowed for existing transfers to get
completed before shutting down.
A graceful shutdown is triggered by an
interrupt signal.
This flag can be set using SFTPGO_GRACE_TIME env
var too. 0 means disabled. (default 0)`)
	_ = viper.BindPFlag(graceTimeKey, cmd.Flags().Lookup(graceTimeFlag))
}

func closeProvider() {
	if err := dataprovider.Close(); err != nil {
		logger.WarnToConsole("Unable to close the data provider: %v", err)
	}
}
