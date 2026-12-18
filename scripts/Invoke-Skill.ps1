<#
.SYNOPSIS
PowerShell runner for standalone skill repository ops-ransomware-incident-response.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/ops-ransomware-incident-response'
)

$ErrorActionPreference = 'Stop'
$SkillId = '441'
$SkillSlug = 'ops-ransomware-incident-response'
$RepoUrl = 'https://github.com/vbc-official/ops-ransomware-incident-response.git'

$RequiredInputs = @(
    @{ Field = 'Dấu hiệu & Phạm vi ảnh hưởng'; Detail = 'Danh sách máy chủ, database hoặc bucket lưu trữ nghi ngờ bị xâm nhập và thời điểm phát hiện đầu tiên.' },
    @{ Field = 'Quyền quản trị Cloud/Hypervisor'; Detail = 'Quyền ngắt card mạng (Security Group / VPC) mà không cần tắt nguồn ngay lập tức.' },
    @{ Field = 'Kho lưu trữ bản sao lưu sạch (Immutable Backup)'; Detail = 'Vị trí bản sao lưu ngoài site (S3/R2 có Object Lock) và thời điểm bản backup sạch gần nhất.' },
    @{ Field = 'Đầu mối liên lạc khẩn cấp'; Detail = 'Danh sách lãnh đạo, đội kỹ thuật, pháp chế và đơn vị ứng cứu sự cố (nếu cần báo cáo).' }
)
$Checklist = @(
    'Biên bản cô lập mạng và Snapshot bảo toàn chứng cứ máy chủ bị sự cố.',
    'Danh sách toàn bộ khóa bí mật/mật khẩu đã được thu hồi và cấp mới.',
    'Báo cáo xác định lỗ hổng gốc (Root Cause) và phương án vá triệt để.',
    'Hạ tầng mới dựng sạch sẽ, đã khôi phục dữ liệu từ bản backup sạch và bật giám sát tăng cường.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Quy trình cô lập, điều tra và khôi phục hệ thống khi bị tấn công Ransomware'
            Category = 'Hạ tầng Cloud, VPS, DevOps & SecOps'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
