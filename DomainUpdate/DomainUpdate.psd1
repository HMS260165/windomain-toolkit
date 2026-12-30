@{
    RootModule        = 'DomainUpdate.psm1'
    ModuleVersion     = '5.12.3'
    GUID              = '3f6c2a9e-8d41-4b7a-9c1e-5a2d7e0b4f13'
    Author            = 'Sachverständigenbüro Schulte'
    CompanyName       = 'Sachverständigenbüro Schulte'
    Copyright         = '(c) 2026 Sachverständigenbüro Schulte, MIT-Lizenz'
    Description       = 'Zentrales Push-Update für Domänen-Arbeitsstationen: Windows Update (WU-API/WSUS) und Third-Party (winget/Chocolatey) mit Inventar, Neustart-Steuerung und CSV/HTML-Report.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @('New-DURdpFile', 'Stop-DUWorkerRun', 'Import-DUConfig', 'Get-DUTargetComputer', 'Test-DUReachability', 'Invoke-DomainUpdate', 'Export-DUReport',
                          'Install-DUWorker', 'Uninstall-DUWorker', 'Get-DUWorkerStatus', 'Publish-DUWorkerPackage', 'Import-DUResult',
                          'Enable-DUWinRMGpo', 'Enable-DUWinRMRemote',
                          'Set-DURebootSchedule', 'Get-DURebootSchedule', 'Clear-DURebootSchedule', 'Get-DUInstallActivity',
                          'Get-DUBlockedUpdate', 'Block-DUUpdate', 'Unblock-DUUpdate', 'Uninstall-DUUpdate', 'Get-DUUpdateHistory',
                          'Reset-DUUpdateCache', 'Update-DUVulnFeed', 'Add-DUVulnPriority',
                          'Send-DUWakeOnLan', 'Send-DUNotification', 'Get-DURing', 'Invoke-DURing', 'Register-DURingSchedule', 'Unregister-DURingSchedule',
                          'New-DUServiceAccount', 'Set-DUScriptSignature', 'Enable-DUWinRMHttps', 'Get-DUCompliance', 'Export-DUComplianceReport',
                          'Initialize-DUCache', 'Sync-DUCache', 'Get-DUCacheStatus',
                          'Restart-DUComputer', 'Stop-DUComputer', 'Get-DUMacTable', 'Update-DUMacTableFromDhcp', 'Update-DUMacTableFromNeighbor', 'Set-DUMacEntry', 'Remove-DUMacEntry', 'Save-DUMacTable',
                          'Export-DUMacTable', 'Import-DUMacTable', 'Get-DUSystemInfo', 'Export-DUSystemReport', 'Export-DUSystemData', 'Find-DUSoftware', 'Install-DUSoftware', 'Uninstall-DUSoftware', 'Install-DURsatTools',
                          'Get-DUDomainDoc', 'Invoke-DUNetworkScan', 'Export-DUDomainDoc', 'Invoke-DUMigration',
                          'Set-DUComputerCredential', 'Get-DUComputerCredential', 'Remove-DUComputerCredential', 'Add-DUTrustedHost', 'Get-DUWebUrl', 'Send-DUMessage', 'Get-DUWarrantyUrl', 'Get-DUSecurityStatus', 'Export-DUSecurityReport', 'Get-DUKnownDevice', 'Set-DUKnownDevice', 'Invoke-DUDocumentationRun', 'Register-DUDocSchedule', 'Unregister-DUDocSchedule', 'Update-DUOuiList',
                          'Get-DUGpo', 'Show-DUGpoReport', 'Edit-DUGpo', 'Backup-DUGpo', 'Get-DUGpoBackup', 'Restore-DUGpo', 'New-DUGpo', 'Set-DUGpoLink', 'Set-DUGpoStatus', 'Copy-DUGpo', 'Remove-DUGpo', 'Get-DUGpoBaseline', 'Get-DUGpoRegistryValue', 'Test-DUGpoBaseline', 'Set-DUGpoBaseline', 'Get-DUSecurityValue', 'Set-DUSecurityValue', 'Get-DUPasswordSaved', 'Test-DUAdmxStore', 'Install-DUAdmx', 'Get-DUTeamViewerId', 'Get-DUTeamViewerExe', 'Get-DUPasswordPolicy', 'Test-DUPasswordPolicy', 'Set-DUPasswordPolicy', 'Read-DUPasswordPolicyValues', 'New-DUPasswordPso', 'Set-DUPasswordPso', 'Get-DUDriveMap', 'New-DUDriveMap', 'Set-DUDriveMap', 'Remove-DUDriveMap', 'Get-DUMapGpoSuggestion', 'Get-DUShareInventory', 'Get-DUDriveSuggestion', 'Export-DUPolicyReport',
                          'Get-DUUser', 'Get-DUGroup', 'Get-DUOrganizationalUnit', 'New-DUUser', 'New-DUHomeFolder', 'Set-DUUser', 'New-DUGroup', 'Set-DUGroupMember', 'Copy-DUGroupMembership', 'New-DUUserShare', 'Get-DUFolderRedirection', 'New-DUFolderRedirection',
                          'Get-DUPrintServer', 'Get-DUPrinterInventory', 'Get-DUPrinter', 'Add-DUPrinter', 'Set-DUPrinter', 'Remove-DUPrinter', 'Install-DUPrinterDriver', 'Get-DUPrinterMap', 'New-DUPrinterMap', 'Set-DUPrinterMap', 'Remove-DUPrinterMap', 'Export-DUPrinterReport',
                          'Get-DUAdHealth', 'Get-DUAdHealthData', 'Invoke-DUAdHealthFix', 'Get-DUAdHealthFixPlan', 'Get-DUAdHealthScript', 'Export-DUAdHealthReport',
                          'Get-DUNetworkTopology', 'Export-DUNetworkMap', 'Test-DUPing',
                          'Get-DUNetDeviceHealth', 'Get-DUNetDeviceHealthFindings', 'Read-DUJsonArray', 'Repair-DUKnownDevice', 'Get-DUInactiveAccount', 'Get-DUInactiveFindings', 'Disable-DUInactiveAccount', 'Enable-DUInactiveAccount', 'Get-DUShareAccess', 'Get-DUShareFindings', 'Export-DUMonthlySecurityReport', 'Register-DUSecurityReportSchedule', 'Unregister-DUSecurityReportSchedule', 'Get-DUVulnOverview', 'Get-DUCertificateHealth', 'Get-DUCertificateFindings', 'Get-DUMonitorUrl', 'Set-DUMonitorUrl', 'Set-DUConfigValue', 'Get-DUBackupHealth', 'Get-DUBackupFindings', 'Export-DUMonitorReport', 'Get-DUMonitorSettings', 'Get-DUNetDeviceProbe', 'Get-DUNetDeviceSettings', 'Invoke-DURawHttp', 'Get-DUOobFirmware', 'Get-DUDriverInventory', 'Invoke-DUDellCommandUpdate', 'Export-DUNetDeviceHealthReport', 'Get-DUFirmwareFromText', 'Test-DUAdRecycleBin', 'Enable-DUAdRecycleBin', 'Get-DUUserRemovalCheck', 'Remove-DUUser', 'Get-DUDeletedUser', 'Restore-DUDeletedUser', 'Find-DUPrintServer', 'Get-DUPrinterHealth', 'Get-DUPrinterHealthData', 'Get-DUPrinterHealthFindings', 'Get-DUPrinterHealthSettings', 'Get-DUPrinterHealthFixPlan', 'Invoke-DUPrinterHealthFix', 'Restore-DUPrinterHealthFix', 'Export-DUPrinterHealthReport', 'Get-DUPrinterNameSuggestion', 'Get-DUPrinterVendor', 'Get-DUPrinterDeviceInfo', 'Test-DUTcpPort',
                          'Get-DUDeviceHealth', 'Get-DUDeviceHealthData', 'Get-DUDeviceHealthFindings', 'Get-DUDeviceHealthFixPlan', 'Invoke-DUDeviceHealthFix', 'Restore-DUDeviceHealthFix', 'Export-DUDeviceHealthReport', 'Test-DULapsSchema', 'Get-DULapsStatus', 'Get-DULapsPolicyValues', 'Initialize-DULaps', 'Get-DULapsPassword', 'Reset-DULapsPassword', 'New-DULocalAdmin', 'Invoke-DUGpoBaselineInteractive', 'Test-DUGpoValueInput',
                          'Test-DUClientReadiness', 'Get-DUClientReadinessFindings', 'Repair-DUClient', 'Enable-DUWorkerGpo', 'New-DUWorkerShare', 'Get-DUWinRMErrorHint',
                          'Get-DUApproval', 'Set-DUApproval', 'Remove-DUApproval', 'Get-DUApprovalRequest', 'Get-DUWindowsVersionStatus', 'Get-DUFeatureVersionSuggestion',
                          'Get-DUEdition', 'Test-DULocalBaseline', 'Set-DULocalBaseline', 'Restore-DULocalBaseline', 'Get-DULocalPasswordPolicy', 'Test-DULocalPasswordPolicy', 'Set-DULocalPasswordPolicy', 'Restore-DULocalPasswordPolicy', 'Get-DULocalAccount', 'New-DULocalAccount', 'Set-DULocalAccountEnabled', 'Set-DULocalAdminMembership', 'Reset-DULocalAccountPassword', 'Remove-DULocalAccount', 'Get-DULocalPrinter', 'Remove-DULocalPrinter', 'Clear-DULocalPrintQueue', 'Remove-DULocalUnusedPrinterDriver', 'Get-DUWindowsUpdateHealth', 'Repair-DUWindowsUpdate', 'Register-DULocalUpdateSchedule', 'Get-DULocalUpdateSchedule', 'Unregister-DULocalUpdateSchedule', 'Start-DULocalUpdateSchedule',
                          'Get-DUSelfUpdate', 'Install-DUSelfUpdate', 'Restore-DUSelfUpdate', 'Get-DUSelfUpdateBackup', 'Set-DUSelfUpdateSkip', 'Test-DUSelfUpdateDue', 'Get-DUSelfUpdateNotice',
                          'Get-DULogAnalysis', 'Get-DULogAnalysisFindings', 'Get-DULogAnalysisSettings', 'Get-DULogRule', 'Search-DUEventLog', 'Export-DULogAnalysisReport',
                          'Get-DUIntrusionCheck', 'Get-DUDhcpDnsCheck', 'Set-DUDhcpDnsAccount', 'Get-DUAdBackup', 'Set-DUAdBackup', 'Get-DUAdBackupCopy', 'Get-DUAdBackupItem', 'Restore-DUAdBackupItem', 'Restore-DUAdBackupInteractive')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags       = @('ActiveDirectory', 'WindowsUpdate', 'winget', 'GPO', 'LAPS', 'Admin')
            ProjectUri = 'https://github.com/HMS260165/windomain-toolkit'
            LicenseUri = 'https://github.com/HMS260165/windomain-toolkit/blob/main/LICENSE'
            Website    = 'https://itschulte.de'
            Contact    = 'info@itschulte.de'
        }
    }
}
