$ErrorActionPreference = 'Stop'
$id = 'Indev.Ronda'
$key = 'HKCU:\Software\Classes\AppUserModelId\' + $id
if (-not (Test-Path $key)) { New-Item $key -Force | Out-Null }
Set-ItemProperty $key DisplayName 'Ronda'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast activationType=''protocol''><visual><binding template=''ToastGeneric''><text>Ronda</text><text/></binding></visual><audio silent=''true''/></toast>')
$xml.DocumentElement.SetAttribute('launch', ([Uri]$env:RONDA_TOAST_REPORT).AbsoluteUri)
$xml.GetElementsByTagName('text').Item(1).InnerText = $env:RONDA_TOAST_TEXT
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
$toast.Tag = 'ronda'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show($toast)
