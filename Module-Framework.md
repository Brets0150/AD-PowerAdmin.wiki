# Modular Framework

AD-PowerAdmin has undergone an entire rework. This tool started with a single purpose, but over time, I kept adding more and more features, eventually turning a simple tool into a monolithic mess. To keep adding features, I needed to create a modular method of loading and managing new functions. I also wanted to enable others to add features without reading through all the tool's code. So, for AD-PowerAdmin to grow, I created a framework for adding functionality.

The core capabilities of the modular framework are:

1. Dynamically build a main menu based on module-defined options.
2. Let the user select a main-menu option, which either runs a module function directly or opens a module-defined sub-menu.
3. Sub-menus group related actions from a single module under one main-menu entry, keeping the main menu uncluttered.
4. Let the user pull a help page for any option (via the `h` command in the main menu).
5. Module-defined unattended jobs that can be triggered on-demand via a scheduled task.
6. Module-defined unattended jobs flagged as `Daily` that run automatically each day when AD-PowerAdmin is installed.

There is an example module you can use as a starting point:
[https://github.com/Brets0150/AD-PowerAdmin/tree/main/Modules_Examples](https://github.com/Brets0150/AD-PowerAdmin/tree/main/Modules_Examples)

---

## Integration Points

Three global hashtables connect every module to the main script. Modules write into them from `Initialize-Module`; the main script reads them to build menus and dispatch commands.

| Hashtable | Purpose |
|---|---|
| `$global:Menu` | Main-menu entries. Each entry either calls a module function directly or calls `Enter-SubMenu` to open a sub-menu. |
| `$global:SubMenus` | Sub-menu definitions. Each entry holds a title and a collection of items (title, label, command) displayed when the user opens that sub-menu from the main menu. |
| `$global:UnattendedJobs` | Scheduled/headless jobs. Triggered by `-Unattended -JobName <key>` or automatically when `Daily = $true`. |

The main script never needs to be modified when a new module is added. Dropping a valid `.psd1`/`.psm1` pair into `Modules/` is sufficient; the auto-discovery loader picks it up at startup.

---

## Menu Architecture

### Pattern 1 -- Direct main-menu entry

Use this when a module exposes only one or two actions. Each action gets its own entry directly in `$global:Menu`.

```powershell
$global:Menu += @{
    'MyAction' = @{
        Title    = "Do My Thing"
        Label    = "Short description of what this does."
        Module   = "AD-PowerAdmin_MyModule"
        Function = "Invoke-MyThing"
        Command  = "Invoke-MyThing"
    }
}
```

When the user selects this entry the main script calls `Invoke-Expression "Invoke-MyThing"` and then redraws the main menu.

### Pattern 2 -- Sub-menu entry (preferred for 3 or more actions)

When a module exposes three or more user-facing actions, register them inside a sub-menu. This keeps the main menu clean: one entry opens the sub-menu, and the user picks from the actions listed there.

**Step 1 -- Register the sub-menu in `$global:SubMenus`.**

The key (`'MyModuleMenu'` below) must be unique across all modules.

```powershell
$global:SubMenus += @{
    'MyModuleMenu' = @{
        Title = "My Module Actions"      # Displayed as the sub-menu heading.
        Items = @{
            'Action1' = @{               # Key must be unique within this sub-menu.
                Title   = "Do Thing One" # ~20 characters or less.
                Label   = "Description of the first action."
                Command = "Invoke-ThingOne"
            }
            'Action2' = @{
                Title   = "Do Thing Two"
                Label   = "Description of the second action."
                Command = 'Invoke-ThingTwo -Parameter "value"'
            }
            'Action3' = @{
                Title   = "Do Thing Three"
                Label   = "Description of the third action."
                Command = "Invoke-ThingThree"
            }
        }
    }
}
```

**Step 2 -- Register a single main-menu entry that opens the sub-menu.**

The `Command` must be `"Enter-SubMenu '<key>'"` where `<key>` matches the key used in `$global:SubMenus`.

```powershell
$global:Menu += @{
    'MyModuleMenu' = @{
        Title    = "My Module Actions"
        Label    = "Manage things provided by My Module."
        Module   = "AD-PowerAdmin_MyModule"
        Function = "Enter-SubMenu"
        Command  = "Enter-SubMenu 'MyModuleMenu'"
    }
}
```

When the user selects this entry the main script calls `Enter-SubMenu 'MyModuleMenu'`, which looks up `$global:SubMenus['MyModuleMenu']`, numbers and displays all items sorted alphabetically by `Title`, and waits for input. Pressing `q` returns to the main menu.

---

## How `Initialize-Module` Should Be Structured

Every module must call `Initialize-Module` at the bottom of its `.psm1` file (outside any function) so that it runs automatically when the module is imported. The function must:

1. **Remove stale entries** at the top, before adding anything new, so the module can be safely reloaded without duplicate keys.
2. **Register sub-menu items** in `$global:SubMenus` (if using Pattern 2).
3. **Register main-menu entries** in `$global:Menu`.
4. **Register unattended jobs** in `$global:UnattendedJobs` (optional).

```powershell
Function Initialize-Module {

    # 1. Remove stale entries (required for safe hot-reload).
    $global:Menu.Remove('MyModuleMenu')
    $global:SubMenus.Remove('MyModuleMenu')
    $global:UnattendedJobs.Remove('MyDailyJob')

    # 2. Register sub-menu items (Pattern 2).
    $global:SubMenus += @{
        'MyModuleMenu' = @{
            Title = "My Module Actions"
            Items = @{
                'Action1' = @{
                    Title   = "Do Thing One"
                    Label   = "Description of the first action."
                    Command = "Invoke-ThingOne"
                }
                'Action2' = @{
                    Title   = "Do Thing Two"
                    Label   = "Description of the second action."
                    Command = "Invoke-ThingTwo"
                }
            }
        }
    }

    # 3. Register the main-menu entry that opens the sub-menu.
    $global:Menu += @{
        'MyModuleMenu' = @{
            Title    = "My Module Actions"
            Label    = "Manage things provided by My Module."
            Module   = "AD-PowerAdmin_MyModule"
            Function = "Enter-SubMenu"
            Command  = "Enter-SubMenu 'MyModuleMenu'"
        }
    }

    # 4. Register unattended jobs (optional).
    $global:UnattendedJobs += @{
        'MyDailyJob' = @{
            Title    = "My Daily Job"
            Label    = "Runs automatically each day."
            Module   = "AD-PowerAdmin_MyModule"
            Function = "Start-MyDailyJob"
            Daily    = $true
            Command  = "Start-MyDailyJob"
        }
    }
}

Initialize-Module   # Must be called at module scope, outside any function.
```

---

## Full Load and Dispatch Flow

```mermaid
graph TD;
subgraph MSL ["Main Script Loading"]
    A[AD-PowerAdmin.ps1]
    B[Import .psd1 Files from Modules Folder]
    C[Loop Through Modules]
    D[Invoke Initialize-Module in Module]
    E[Append to global:Menu]
    S[Append to global:SubMenus]
    F[Build Main Menu from global:Menu]
    M[Append global:UnattendedJobs]
end
subgraph IM["Interactive Mode"]
    G[Display Main Menu]
    H{{User Selects Option}}
    I[Run Function from a Module]
    SM[Enter-SubMenu]
    SMI{{User Selects Sub-Menu Option}}
    SMR[Run Sub-Menu Function from a Module]
    SMQ[Q -- Return to Main Menu]
    J[Help Option]
    K[Output the options content of the functions .DESCRIPTION]
    L[Quit]
end
subgraph UM["Unattended Mode"]
    Q[Run -JobName MyJob -JobVar1 test]
    R[Exit Script]
end
N{-Unattended Mode?}
    A --> B
    B --> C
    C --> D
    D -->|For Each| E
    F --> D
    E --> S
    S --> M
    F -->|All Modules Loaded| N
    M --> F
    G --> H
    I --> G
    H ---> |Select Option| J & L & I & SM
    SM --> SMI
    SMI --> SMR & SMQ
    SMR --> SMI
    SMQ --> G
    J --> K
    K --> G
    N -->|True| Q
    N -->|False| G
    Q --> R
```

---

## Key Rules for Module Developers

| Rule | Detail |
|---|---|
| Always call `Initialize-Module` at module scope | The bare call at the bottom of the `.psm1` is what connects the module to the menu system on import. |
| Always remove stale keys before re-adding | Call `$global:Menu.Remove(...)`, `$global:SubMenus.Remove(...)`, and `$global:UnattendedJobs.Remove(...)` at the top of `Initialize-Module` for every key you register. |
| Use sub-menus for 3 or more actions | One main-menu slot per module; put all actions in `$global:SubMenus`. |
| Sub-menu key must match exactly | The key in `$global:SubMenus` and the string passed to `Enter-SubMenu` must be identical. |
| Export every public function | Any function named in a `Command` string must appear in `FunctionsToExport` in the `.psd1` manifest. Missing = invisible to the main script. |
| ASCII only | Do not use non-ASCII characters (emoji, smart quotes, check marks, etc.) in `.ps1` or `.psm1` files. They cause encoding-related parse failures across environments. |
| Use `$global:ReportsPath` for output | Never hardcode file paths. |

#
