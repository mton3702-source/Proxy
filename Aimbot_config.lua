-- ==========================================
-- AIMBOT CONFIGURATION DATA (Lua Script)
-- Version: 4.0.0
-- Description: Cấu hình Aimbot tối thượng (Mượt + Chống quét) - Nâng cấp
-- ==========================================

local AimbotData = {
    type        = "lua",
    version     = "4.0.0",
    description = "Cấu hình Aimbot tối thượng (Mượt + Chống quét) - Nâng cấp",

    meta = {
        author     = "user",
        created_at = "2026-12-08",
        schema     = "aimbot.schema.v4",
        enabled    = true
    },

    config = {
        target_priority = {"head", "chest"},
        fov             = 120,
        smooth          = 0.35,
        max_distance    = 300,
        prediction      = true,
        ignore_knocked  = true,
        vis_check       = true,
        aim_key         = "fire_button"
    },

    advanced = {
        fov_mode              = "dynamic",
        fov_scale_by_distance = true,
        smooth_mode           = "adaptive",
        smooth_min            = 0.15,
        smooth_max            = 0.60,
        prediction_strength   = 0.8,
        vis_check_method      = "raycast",
        aim_bone_fallback     = "chest",
        team_check            = true,
        dead_check            = true,
        max_targets           = 1,
        switch_delay_ms       = 120
    },

    filters = {
        min_distance      = 0,
        max_distance_hard = 500,
        ignore_teammates  = true,
        ignore_invisible  = true,
        ignore_knocked    = true,
        ignore_shielded   = false,
        priority_bone_weights = {
            head   = 1.0,
            chest  = 0.7,
            pelvis = 0.4
        }
    },

    hotkeys = {
        aim    = "fire_button",
        toggle = "F4",
        panic  = "END"
    },

    limits = {
        max_fov            = 180,
        min_fov            = 10,
        max_smooth         = 1.0,
        min_smooth         = 0.0,
        max_distance_limit = 1000
    }
}

-- ==========================================
-- HÀM TIỆN ÍCH (UTILITIES)
-- ==========================================

-- 1. Hàm lấy giá trị cấu hình (an toàn)
function AimbotData.getValue(section, key)
    if AimbotData[section] and AimbotData[section][key] then
        return AimbotData[section][key]
    end
    return nil
end

-- 2. Hàm in toàn bộ cấu hình ra console
function AimbotData.printConfig()
    print("===== AIMBOT CONFIG v" .. AimbotData.version .. " =====")
    print("Desc: " .. AimbotData.description)
    print("Meta: author=" .. AimbotData.meta.author .. " schema=" .. AimbotData.meta.schema .. " enabled=" .. tostring(AimbotData.meta.enabled))
    
    print("-- Core --")
    print("FOV: " .. AimbotData.config.fov .. " | Smooth: " .. AimbotData.config.smooth .. " | MaxDist: " .. AimbotData.config.max_distance)
    print("Priority: " .. table.concat(AimbotData.config.target_priority, ", "))
    
    print("-- Advanced --")
    print("FOVMode: " .. AimbotData.advanced.fov_mode .. " | SmoothMode: " .. AimbotData.advanced.smooth_mode)
    
    print("-- Hotkeys --")
    print("Aim: " .. AimbotData.hotkeys.aim .. " | Toggle: " .. AimbotData.hotkeys.toggle .. " | Panic: " .. AimbotData.hotkeys.panic)
    print("=========================")
end

-- 3. Hàm Validate (Clamp giá trị an toàn)
function AimbotData.validate()
    local function clamp(val, min, max, name)
        if val < min then
            print("[!] " .. name .. " quá nhỏ, đã đặt lại thành " .. min)
            return min
        elseif val > max then
            print("[!] " .. name .. " quá lớn, đã đặt lại thành " .. max)
            return max
        end
        return val
    end

    AimbotData.config.fov = clamp(AimbotData.config.fov, AimbotData.limits.min_fov, AimbotData.limits.max_fov, "FOV")
    AimbotData.config.smooth = clamp(AimbotData.config.smooth, AimbotData.limits.min_smooth, AimbotData.limits.max_smooth, "Smooth")
    AimbotData.config.max_distance = clamp(AimbotData.config.max_distance, 1, AimbotData.limits.max_distance_limit, "MaxDistance")
    
    if #AimbotData.config.target_priority == 0 then
        AimbotData.config.target_priority = {"head", "chest"}
    end
end

-- Tự động validate khi load file
AimbotData.validate()

-- Trả về bảng dữ liệu để file khác có thể require
return AimbotData
