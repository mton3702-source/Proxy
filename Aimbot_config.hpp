#pragma once
#include <string>
#include <vector>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

// ===== Struct cấu hình =====
struct AimbotConfig {
    std::string type        = "json";
    std::string version     = "3.0.0";
    std::string description = "Cấu hình Aimbot tối thượng (Mượt + Chống quét)";

    std::vector<std::string> target_priority{"head", "chest"};
    int   fov            = 120;
    float smooth         = 0.35f;
    int   max_distance   = 300;
    bool  prediction     = true;
    bool  ignore_knocked = true;
    bool  vis_check      = true;
    std::string aim_key  = "fire_button";
};

// ===== Validate giá trị =====
inline bool ValidateConfig(AimbotConfig& c) {
    bool ok = true;
    if (c.fov < 0 || c.fov > 180) {
        std::cerr << "[!] FOV không hợp lệ (" << c.fov << "), đặt lại 120\n";
        c.fov = 120; ok = false;
    }
    if (c.smooth < 0.0f || c.smooth > 1.0f) {
        std::cerr << "[!] Smooth không hợp lệ (" << c.smooth << "), đặt lại 0.35\n";
        c.smooth = 0.35f; ok = false;
    }
    if (c.max_distance <= 0) {
        std::cerr << "[!] MaxDistance không hợp lệ, đặt lại 300\n";
        c.max_distance = 300; ok = false;
    }
    if (c.target_priority.empty()) {
        std::cerr << "[!] target_priority rỗng, dùng mặc định\n";
        c.target_priority = {"head", "chest"}; ok = false;
    }
    return ok;
}

// ===== Parse JSON -> Struct =====
inline bool LoadAimbotConfig(const std::string& path, AimbotConfig& out) {
    std::ifstream f(path);
    if (!f.is_open()) {
        std::cerr << "[!] Không mở được file: " << path << "\n";
        return false;
    }

    json j;
    try { f >> j; }
    catch (const std::exception& e) {
        std::cerr << "[!] Lỗi parse JSON: " << e.what() << "\n";
        return false;
    }

    if (!j.contains("AimbotConfig")) {
        std::cerr << "[!] Thiếu key 'AimbotConfig'\n";
        return false;
    }

    const auto& root = j["AimbotConfig"];
    const auto& cfg  = root["config"];

    out.type        = root.value("type", "json");
    out.version     = root.value("version", "0.0.0");
    out.description = root.value("description", "");

    out.target_priority = cfg.value("target_priority",
                                    std::vector<std::string>{"head", "chest"});
    out.fov            = cfg.value("fov", 120);
    out.smooth         = cfg.value("smooth", 0.35f);
    out.max_distance   = cfg.value("max_distance", 300);
    out.prediction     = cfg.value("prediction", true);
    out.ignore_knocked = cfg.value("ignore_knocked", true);
    out.vis_check      = cfg.value("vis_check", true);
    out.aim_key        = cfg.value("aim_key", std::string("fire_button"));

    ValidateConfig(out);
    return true;
}

// ===== Ghi Struct -> JSON =====
inline bool SaveAimbotConfig(const std::string& path, const AimbotConfig& c) {
    json j;
    j["AimbotConfig"] = {
        {"type", c.type},
        {"version", c.version},
        {"description", c.description},
        {"config", {
            {"target_priority", c.target_priority},
            {"fov", c.fov},
            {"smooth", c.smooth},
            {"max_distance", c.max_distance},
            {"prediction", c.prediction},
            {"ignore_knocked", c.ignore_knocked},
            {"vis_check", c.vis_check},
            {"aim_key", c.aim_key}
        }}
    };

    std::ofstream f(path);
    if (!f.is_open()) {
        std::cerr << "[!] Không ghi được file: " << path << "\n";
        return false;
    }
    f << j.dump(2);
    return true;
}

// ===== In cấu hình =====
inline void PrintConfig(const AimbotConfig& c) {
    std::cout << "===== AIMBOT CONFIG =====\n";
    std::cout << "Type        : " << c.type << "\n";
    std::cout << "Version     : " << c.version << "\n";
    std::cout << "Description : " << c.description << "\n";

    std::cout << "Priority    : ";
    for (const auto& p : c.target_priority) std::cout << p << " ";
    std::cout << "\n";

    std::cout << "FOV         : " << c.fov << "\n";
    std::cout << "Smooth      : " << c.smooth << "\n";
    std::cout << "MaxDistance : " << c.max_distance << "\n";
    std::cout << "Prediction  : " << (c.prediction ? "ON" : "OFF") << "\n";
    std::cout << "IgnoreKnock : " << (c.ignore_knocked ? "ON" : "OFF") << "\n";
    std::cout << "VisCheck    : " << (c.vis_check ? "ON" : "OFF") << "\n";
    std::cout << "AimKey      : " << c.aim_key << "\n";
    std::cout << "=========================\n";
}
