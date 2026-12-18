package com.example.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp

/**
 * Lightweight self-contained vector icons replacing `material-icons-extended`
 * so the APK avoids bundling tens of thousands of unused Material vector classes.
 */
object NexusIcons {

    val Apps: ImageVector by lazy {
        vector(
            "Apps",
            "M4,8h4V4H4V8z M10,20h4v-4h-4V20z M4,20h4v-4H4V20z M4,14h4v-4H4V14z M10,14h4v-4h-4V14z M16,4v4h4V4H16z M10,8h4V4h-4V8z M16,14h4v-4h-4V14z M16,20h4v-4h-4V20z"
        )
    }

    val ArrowDownward: ImageVector by lazy {
        vector(
            "ArrowDownward",
            "M20,12l-1.41,-1.41L13,16.17V4h-2v12.17l-5.58,-5.59L4,12l8,8L20,12z"
        )
    }

    val Cloud: ImageVector by lazy {
        vector(
            "Cloud",
            "M19.35,10.04C18.67,6.59 15.64,4 12,4C9.11,4 6.6,5.64 5.35,8.04C2.34,8.36 0,10.91 0,14c0,3.31 2.69,6 6,6h13c2.76,0 5,-2.24 5,-5C24,12.36 21.95,10.22 19.35,10.04z"
        )
    }

    val CloudOff: ImageVector by lazy {
        vector(
            "CloudOff",
            "M19.35,10.04C18.67,6.59 15.64,4 12,4c-1.48,0 -2.85,0.43 -4.01,1.17l1.46,1.46C10.21,6.23 11.08,6 12,6c3.04,0 5.5,2.46 5.5,5.5v0.5H19c1.66,0 3,1.34 3,3c0,1.13 -0.64,2.11 -1.56,2.62l1.45,1.45C23.16,18.16 24,16.68 24,15c0,-2.64 -2.05,-4.78 -4.65,-4.96z M3,5.27l2.75,2.74C2.56,8.15 0,10.77 0,14c0,3.31 2.69,6 6,6h11.73l2,2L21,20.73L4.27,4L3,5.27z M7.73,10l8,8H6c-2.21,0 -4,-1.79 -4,-4s1.79,-4 4,-4H7.73z"
        )
    }

    val Code: ImageVector by lazy {
        vector(
            "Code",
            "M9.4,16.6L4.8,12l4.6,-4.6L8,6l-6,6l6,6L9.4,16.6z M14.6,16.6l4.6,-4.6l-4.6,-4.6L16,6l6,6l-6,6L14.6,16.6z"
        )
    }

    val Computer: ImageVector by lazy {
        vector(
            "Computer",
            "M20,18c1.1,0 1.99,-0.9 1.99,-2L22,6c0,-1.1 -0.9,-2 -2,-2H4C2.9,4 2,4.9 2,6v10c0,1.1 0.9,2 2,2H0v2h24v-2H20z M4,6h16v10H4V6z"
        )
    }

    val ContentCopy: ImageVector by lazy {
        vector(
            "ContentCopy",
            "M16,1H4C2.9,1 2,1.9 2,3v14h2V3h12V1z M19,5H8C6.9,5 6,5.9 6,7v14c0,1.1 0.9,2 2,2h11c1.1,0 2,-0.9 2,-2V7C21,5.9 20.1,5 19,5z M19,21H8V7h11V21z"
        )
    }

    val DeleteOutline: ImageVector by lazy {
        vector(
            "DeleteOutline",
            "M6,19c0,1.1 0.9,2 2,2h8c1.1,0 2,-0.9 2,-2V7H6V19z M8,9h8v10H8V9z M15.5,4l-1,-1h-5l-1,1H5v2h14V4H15.5z"
        )
    }

    val DeleteSweep: ImageVector by lazy {
        vector(
            "DeleteSweep",
            "M15,16h4v2h-4V16z M15,8h7v2h-7V8z M15,12h6v2h-6V12z M3,18c0,1.1 0.9,2 2,2h6c1.1,0 2,-0.9 2,-2V8H3V18z M14,5h-3l-1,-1H6L5,5H2v2h12V5z"
        )
    }

    val Description: ImageVector by lazy {
        vector(
            "Description",
            "M14,2H6C4.9,2 4.01,2.9 4.01,4L4,20c0,1.1 0.89,2 1.99,2H18c1.1,0 2,-0.9 2,-2V8L14,2z M16,18H8v-2h8V18z M16,14H8v-2h8V14z M13,9V3.5L18.5,9H13z"
        )
    }

    val DesktopWindows: ImageVector by lazy {
        vector(
            "DesktopWindows",
            "M21,2H3C1.9,2 1,2.9 1,4v12c0,1.1 0.9,2 2,2h7l-2,3v1h8v-1l-2,-3h7c1.1,0 2,-0.9 2,-2V4C23,2.9 22.1,2 21,2z M21,14H3V4h18V14z"
        )
    }

    val Devices: ImageVector by lazy {
        vector(
            "Devices",
            "M4,6h18V4H4C2.9,4 2,4.9 2,6v11H0v3h14v-3H4V6z M23,8h-6c-0.55,0 -1,0.45 -1,1v10c0,0.55 0.45,1 1,1h6c0.55,0 1,-0.45 1,-1V9C24,8.45 23.55,8 23,8z M22,17h-4v-7h4V17z"
        )
    }

    val ErrorOutline: ImageVector by lazy {
        vector(
            "ErrorOutline",
            "M11,15h2v2h-2V15z M11,7h2v6h-2V7z M11.99,2C6.47,2 2,6.48 2,12s4.47,10 9.99,10C17.52,22 22,17.52 22,12S17.52,2 11.99,2z M12,20c-4.42,0 -8,-3.58 -8,-8s3.58,-8 8,-8s8,3.58 8,8S16.42,20 12,20z"
        )
    }

    val ExpandLess: ImageVector by lazy {
        vector(
            "ExpandLess",
            "M12,8l-6,6l1.41,1.41L12,10.83l4.59,4.58L18,14L12,8z"
        )
    }

    val ExpandMore: ImageVector by lazy {
        vector(
            "ExpandMore",
            "M16.59,8.59L12,13.17L7.41,8.59L6,10l6,6l6,-6L16.59,8.59z"
        )
    }

    val FileOpen: ImageVector by lazy {
        vector(
            "FileOpen",
            "M13,14h-2v-2h2V14z M13,10h-2V8h2V10z M14,2H6C4.9,2 4,2.9 4,4v16c0,1.1 0.89,2 1.99,2H15v-2H6V4h7v5h5v4h2V8L14,2z M17,21.66V16h5.66v2h-2.24l2.95,2.95l-1.41,1.41L19,19.41v2.24H17z"
        )
    }

    val FitScreen: ImageVector by lazy {
        vector(
            "FitScreen",
            "M17,4h3c1.1,0 2,0.9 2,2v2h-2V6h-3V4z M4,8V6h3V4H4C2.9,4 2,4.9 2,6v2H4z M20,16v2h-3v2h3c1.1,0 2,-0.9 2,-2v-2H20z M7,18H4v-2H2v2c0,1.1 0.9,2 2,2h3V18z M18,8H6v8h12V8z"
        )
    }

    val Folder: ImageVector by lazy {
        vector(
            "Folder",
            "M10,4H4C2.9,4 2.01,4.9 2.01,6L2,18c0,1.1 0.9,2 2,2h16c1.1,0 2,-0.9 2,-2V8c0,-1.1 -0.9,-2 -2,-2h-8L10,4z"
        )
    }

    val FolderOpen: ImageVector by lazy {
        vector(
            "FolderOpen",
            "M20,6h-8l-2,-2H4C2.9,4 2.01,4.9 2.01,6L2,18c0,1.1 0.9,2 2,2h16c1.1,0 2,-0.9 2,-2V8C22,6.9 21.1,6 20,6z M20,18H4V8h16V18z"
        )
    }

    val Fullscreen: ImageVector by lazy {
        vector(
            "Fullscreen",
            "M7,14H5v5h5v-2H7V14z M5,10h2V7h3V5H5V10z M17,17h-3v2h5v-5h-2V17z M14,5v2h3v3h2V5H14z"
        )
    }

    val History: ImageVector by lazy {
        vector(
            "History",
            "M13,3c-4.97,0 -9,4.03 -9,9H1l3.89,3.89l0.07,0.14L9,12H6c0,-3.87 3.13,-7 7,-7s7,3.13 7,7s-3.13,7 -7,7c-1.93,0 -3.68,-0.79 -4.94,-2.06l-1.42,1.42C8.27,19.99 10.51,21 13,21c4.97,0 9,-4.03 9,-9S17.97,3 13,3z M12,8v5l4.28,2.54l0.72,-1.21l-3.5,-2.08V8H12z"
        )
    }

    val Image: ImageVector by lazy {
        vector(
            "Image",
            "M21,19V5c0,-1.1 -0.9,-2 -2,-2H5C3.9,3 3,3.9 3,5v14c0,1.1 0.9,2 2,2h14C20.1,21 21,20.1 21,19z M8.5,13.5l2.5,3.01L14.5,12l4.5,6H5L8.5,13.5z"
        )
    }

    val Key: ImageVector by lazy {
        vector(
            "Key",
            "M12.65,10C11.83,7.67 9.61,6 7,6c-3.31,0 -6,2.69 -6,6s2.69,6 6,6c2.61,0 4.83,-1.67 5.65,-4H17v4h4v-4h2v-4H12.65z M7,14c-1.1,0 -2,-0.9 -2,-2s0.9,-2 2,-2s2,0.9 2,2S8.1,14 7,14z"
        )
    }

    val Keyboard: ImageVector by lazy {
        vector(
            "Keyboard",
            "M20,5H4C2.9,5 2.01,5.9 2.01,7L2,17c0,1.1 0.9,2 2,2h16c1.1,0 2,-0.9 2,-2V7C22,5.9 21.1,5 20,5z M11,8h2v2h-2V8z M11,11h2v2h-2V11z M8,8h2v2H8V8z M8,11h2v2H8V11z M7,13H5v-2h2V13z M7,10H5V8h2V10z M16,17H8v-2h8V17z M16,13h-2v-2h2V13z M16,10h-2V8h2V10z M19,13h-2v-2h2V13z M19,10h-2V8h2V10z"
        )
    }

    val KeyboardHide: ImageVector by lazy {
        vector(
            "KeyboardHide",
            "M20,3H4C2.9,3 2.01,3.9 2.01,5L2,15c0,1.1 0.9,2 2,2h16c1.1,0 2,-0.9 2,-2V5C22,3.9 21.1,3 20,3z M11,6h2v2h-2V6z M11,9h2v2h-2V9z M8,6h2v2H8V6z M8,9h2v2H8V9z M7,11H5V9h2V11z M7,8H5V6h2V8z M16,15H8v-2h8V15z M16,11h-2V9h2V11z M16,8h-2V6h2V8z M19,11h-2V9h2V11z M19,8h-2V6h2V8z M12,23l4,-4H8L12,23z"
        )
    }

    val Language: ImageVector by lazy {
        vector(
            "Language",
            "M11.99,2C6.47,2 2,6.48 2,12s4.47,10 9.99,10C17.52,22 22,17.52 22,12S17.52,2 11.99,2z M18.92,8h-2.95c-0.32,-1.25 -0.78,-2.45 -1.38,-3.56C16.43,5.07 17.96,6.34 18.92,8z M12,4.04c0.83,1.2 1.48,2.53 1.91,3.96h-3.82C10.52,6.57 11.17,5.24 12,4.04z M4.26,14C4.1,13.36 4,12.69 4,12s0.1,-1.36 0.26,-2h3.38c-0.08,0.66 -0.14,1.32 -0.14,2s0.06,1.34 0.14,2H4.26z M5.08,16h2.95c0.32,1.25 0.78,2.45 1.38,3.56C7.57,18.93 6.04,17.66 5.08,16z M8.03,8H5.08C6.04,6.34 7.57,5.07 9.41,4.44C8.81,5.55 8.35,6.75 8.03,8z M12,19.96c-0.83,-1.2 -1.48,-2.53 -1.91,-3.96h3.82C13.48,17.43 12.83,18.76 12,19.96z M14.34,14H9.66c-0.09,-0.66 -0.16,-1.32 -0.16,-2s0.07,-1.35 0.16,-2h4.68c0.09,0.65 0.16,1.32 0.16,2S14.43,13.34 14.34,14z M14.59,19.56c0.6,-1.11 1.06,-2.31 1.38,-3.56h2.95C17.96,17.65 16.43,18.93 14.59,19.56z M16.36,14c0.08,-0.66 0.14,-1.32 0.14,-2s-0.06,-1.34 -0.14,-2h3.38c0.16,0.64 0.26,1.31 0.26,2s-0.1,1.36 -0.26,2H16.36z"
        )
    }

    val Link: ImageVector by lazy {
        vector(
            "Link",
            "M3.9,12c0,-1.71 1.39,-3.1 3.1,-3.1h4V7H7c-2.76,0 -5,2.24 -5,5s2.24,5 5,5h4v-1.9H7C5.29,15.1 3.9,13.71 3.9,12z M8,13h8v-2H8V13z M17,7h-4v1.9h4c1.71,0 3.1,1.39 3.1,3.1s-1.39,3.1 -3.1,3.1h-4V17h4c2.76,0 5,-2.24 5,-5S19.76,7 17,7z"
        )
    }

    val LinkOff: ImageVector by lazy {
        vector(
            "LinkOff",
            "M17,7h-4v1.9h4c1.71,0 3.1,1.39 3.1,3.1c0,1.43 -0.98,2.63 -2.31,2.98l1.46,1.46C20.88,15.61 22,13.95 22,12C22,9.24 19.76,7 17,7z M16,11h-2.19l2,2H16V11z M2,4.27l3.11,3.11C3.29,8.12 2,9.91 2,12c0,2.76 2.24,5 5,5h4v-1.9H7c-1.71,0 -3.1,-1.39 -3.1,-3.1c0,-1.59 1.21,-2.9 2.76,-3.07L8.73,11H8v2h2.73L13,15.27V17h1.73l4.01,4L20,19.74L3.27,3L2,4.27z"
        )
    }

    val ListAlt: ImageVector by lazy {
        vector(
            "ListAlt",
            "M19,5v14H5V5H19 M19.1,3H4.9C3.9,3 3,3.9 3,4.9v14.2c0,1 0.9,1.9 1.9,1.9h14.2c1,0 1.9,-0.9 1.9,-1.9V4.9C21,3.9 20.1,3 19.1,3z M11,7h6v2h-6V7z M11,11h6v2h-6V11z M11,15h6v2h-6V15z M7,7h2v2H7V7z M7,11h2v2H7V11z M7,15h2v2H7V15z"
        )
    }

    val Mouse: ImageVector by lazy {
        vector(
            "Mouse",
            "M13,1.07V9h7C20,4.92 16.95,1.56 13,1.07z M4,15c0,4.42 3.58,8 8,8s8,-3.58 8,-8v-4H4V15z M11,1.07C7.05,1.56 4,4.92 4,9h7V1.07z"
        )
    }

    val OpenInNew: ImageVector by lazy {
        vector(
            "OpenInNew",
            "M19,19H5V5h7V3H5C3.89,3 3,3.9 3,5v14c0,1.1 0.89,2 2,2h14c1.1,0 2,-0.9 2,-2v-7h-2V19z M14,3v2h3.59l-9.83,9.83l1.41,1.41L19,6.41V10h2V3H14z"
        )
    }

    val PanTool: ImageVector by lazy {
        vector(
            "PanTool",
            "M23,5.5V20c0,2.2 -1.8,4 -4,4h-7.3c-1.08,0 -2.1,-0.43 -2.85,-1.19L1,14.83c0,0 1.26,-1.23 1.3,-1.25c0.22,-0.19 0.49,-0.29 0.79,-0.29c0.22,0 0.42,0.06 0.6,0.16c0.04,0.01 4.31,2.46 4.31,2.46V4c0,-0.83 0.67,-1.5 1.5,-1.5S11,3.17 11,4v7h1V1.5C12,0.67 12.67,0 13.5,0S15,0.67 15,1.5V11h1V2.5C16,1.67 16.67,1 17.5,1S19,1.67 19,2.5V11h1V5.5C20,4.67 20.67,4 21.5,4S23,4.67 23,5.5z"
        )
    }

    val PowerSettingsNew: ImageVector by lazy {
        vector(
            "PowerSettingsNew",
            "M13,3h-2v10h2V3z M17.83,5.17l-1.42,1.42C17.99,7.86 19,9.81 19,12c0,3.87 -3.13,7 -7,7s-7,-3.13 -7,-7c0,-2.19 1.01,-4.14 2.58,-5.42L6.17,5.17C4.23,6.82 3,9.26 3,12c0,4.97 4.03,9 9,9s9,-4.03 9,-9C21,9.26 19.77,6.82 17.83,5.17z"
        )
    }

    val Remove: ImageVector by lazy {
        vector(
            "Remove",
            "M19,13H5v-2h14V13z"
        )
    }

    val Replay: ImageVector by lazy {
        vector(
            "Replay",
            "M12,5V1L7,6l5,5V7c3.31,0 6,2.69 6,6s-2.69,6 -6,6s-6,-2.69 -6,-6H4c0,4.42 3.58,8 8,8s8,-3.58 8,-8S16.42,5 12,5z"
        )
    }

    val RestartAlt: ImageVector by lazy {
        vector(
            "RestartAlt",
            "M12,5V2L8,6l4,4V7c3.31,0 6,2.69 6,6c0,2.97 -2.17,5.43 -5,5.91v2.02C16.95,20.44 20,17.08 20,13C20,8.58 16.42,5 12,5z M6,13c0,-1.65 0.67,-3.15 1.76,-4.24L6.34,7.34C4.9,8.79 4,10.79 4,13c0,4.08 3.05,7.44 7,7.93v-2.02C8.17,18.43 6,15.97 6,13z"
        )
    }

    val Schedule: ImageVector by lazy {
        vector(
            "Schedule",
            "M11.99,2C6.47,2 2,6.48 2,12s4.47,10 9.99,10C17.52,22 22,17.52 22,12S17.52,2 11.99,2z M12,20c-4.42,0 -8,-3.58 -8,-8s3.58,-8 8,-8s8,3.58 8,8S16.42,20 12,20z M12.5,7H11v6l5.25,3.15l0.75,-1.23l-4.5,-2.67V7z"
        )
    }

    val ScreenRotation: ImageVector by lazy {
        vector(
            "ScreenRotation",
            "M16.48,2.52c3.27,1.55 5.61,4.72 5.97,8.48h1.5C23.44,4.84 18.29,0 12,0l-0.66,0.03l3.81,3.81L16.48,2.52z M10.23,1.75c-0.59,-0.59 -1.54,-0.59 -2.12,0L1.75,8.11c-0.59,0.59 -0.59,1.54 0,2.12l12.02,12.02c0.59,0.59 1.54,0.59 2.12,0l6.36,-6.36c0.59,-0.59 0.59,-1.54 0,-2.12L10.23,1.75z M14.83,21.19L2.81,9.17l6.36,-6.36l12.02,12.02L14.83,21.19z M7.52,21.48C4.25,19.94 1.91,16.76 1.55,13H0.05C0.56,19.16 5.71,24 12,24l0.66,-0.03l-3.81,-3.81L7.52,21.48z"
        )
    }

    val Security: ImageVector by lazy {
        vector(
            "Security",
            "M12,1L3,5v6c0,5.55 3.84,10.74 9,12c5.16,-1.26 9,-6.45 9,-12V5L12,1z M12,11.99h7c-0.53,4.12 -3.28,7.79 -7,8.94V12H5V6.3l7,-3.11V11.99z"
        )
    }

    val StayCurrentLandscape: ImageVector by lazy {
        vector(
            "StayCurrentLandscape",
            "M1.01,7L1,17c0,1.1 0.9,2 2,2h18c1.1,0 2,-0.9 2,-2V7c0,-1.1 -0.9,-2 -2,-2H3C1.9,5 1.01,5.9 1.01,7z M19,7v10H5V7H19z"
        )
    }

    val StayCurrentPortrait: ImageVector by lazy {
        vector(
            "StayCurrentPortrait",
            "M17,1.01L7,1C5.9,1 5,1.9 5,3v18c0,1.1 0.9,2 2,2h10c1.1,0 2,-0.9 2,-2V3C19,1.9 18.1,1.01 17,1.01z M17,19H7V5h10V19z"
        )
    }

    val Stop: ImageVector by lazy {
        vector(
            "Stop",
            "M6,6h12v12H6V6z"
        )
    }

    val SwapVert: ImageVector by lazy {
        vector(
            "SwapVert",
            "M16,17.01V10h-2v7.01h-3L15,21l4,-3.99H16z M9,3L5,6.99h3V14h2V6.99h3L9,3z"
        )
    }

    val Terminal: ImageVector by lazy {
        vector(
            "Terminal",
            "M20,4H4C2.89,4 2,4.9 2,6v12c0,1.1 0.89,2 2,2h16c1.1,0 2,-0.9 2,-2V6C22,4.9 21.11,4 20,4z M20,18H4V8h16V18z M18,17h-6v-2h6V17z M7.5,17l-1.41,-1.41L8.67,13l-2.59,-2.59L7.5,9l4,4L7.5,17z"
        )
    }

    val TouchApp: ImageVector by lazy {
        vector(
            "TouchApp",
            "M9,11.24V7.5C9,6.12 10.12,5 11.5,5S14,6.12 14,7.5v3.74c1.21,-0.81 2,-2.18 2,-3.74C16,5.01 13.99,3 11.5,3S7,5.01 7,7.5C7,9.06 7.79,10.43 9,11.24z M18.84,15.87l-4.54,-2.26c-0.17,-0.07 -0.35,-0.11 -0.54,-0.11H13v-6C13,6.67 12.33,6 11.5,6S10,6.67 10,7.5v10.74c-3.6,-0.76 -3.54,-0.75 -3.67,-0.75c-0.31,0 -0.59,0.13 -0.79,0.33l-0.79,0.8l4.94,4.94C9.96,23.83 10.34,24 10.75,24h6.79c0.75,0 1.33,-0.55 1.44,-1.28l0.75,-5.27c0.01,-0.07 0.02,-0.14 0.02,-0.2C19.75,16.63 19.37,16.09 18.84,15.87z"
        )
    }

    val Tune: ImageVector by lazy {
        vector(
            "Tune",
            "M3,17v2h6v-2H3z M3,5v2h10V5H3z M13,21v-2h8v-2h-8v-2h-2v6H13z M7,9v2H3v2h4v2h2V9H7z M21,13v-2H11v2H21z M15,9h2V7h4V5h-4V3h-2V9z"
        )
    }

    val UnfoldMore: ImageVector by lazy {
        vector(
            "UnfoldMore",
            "M12,5.83L15.17,9l1.41,-1.41L12,3L7.41,7.59L8.83,9L12,5.83z M12,18.17L8.83,15l-1.41,1.41L12,21l4.59,-4.59L15.17,15L12,18.17z"
        )
    }

    val VerifiedUser: ImageVector by lazy {
        vector(
            "VerifiedUser",
            "M12,1L3,5v6c0,5.55 3.84,10.74 9,12c5.16,-1.26 9,-6.45 9,-12V5L12,1z M10,17l-4,-4l1.41,-1.41L10,14.17l6.59,-6.59L18,9L10,17z"
        )
    }

    val Visibility: ImageVector by lazy {
        vector(
            "Visibility",
            "M12,4.5C7,4.5 2.73,7.61 1,12c1.73,4.39 6,7.5 11,7.5s9.27,-3.11 11,-7.5C21.27,7.61 17,4.5 12,4.5z M12,17c-2.76,0 -5,-2.24 -5,-5s2.24,-5 5,-5s5,2.24 5,5S14.76,17 12,17z M12,9c-1.66,0 -3,1.34 -3,3s1.34,3 3,3s3,-1.34 3,-3S13.66,9 12,9z"
        )
    }

    val VisibilityOff: ImageVector by lazy {
        vector(
            "VisibilityOff",
            "M12,7c2.76,0 5,2.24 5,5c0,0.65 -0.13,1.26 -0.36,1.83l2.92,2.92C21.07,15.49 22.27,13.86 23,12c-1.73,-4.39 -6,-7.5 -11,-7.5c-1.4,0 -2.74,0.25 -3.98,0.7l2.16,2.16C10.74,7.13 11.35,7 12,7z M2,4.27l2.28,2.28l0.46,0.46C3.08,8.3 1.78,10.02 1,12c1.73,4.39 6,7.5 11,7.5c1.55,0 3.03,-0.3 4.38,-0.84l0.42,0.42L19.73,22L21,20.73L3.27,3L2,4.27z M7.53,9.8l1.55,1.55C9.03,11.56 9,11.78 9,12c0,1.66 1.34,3 3,3c0.22,0 0.44,-0.03 0.65,-0.08l1.55,1.55C13.53,16.8 12.79,17 12,17c-2.76,0 -5,-2.24 -5,-5C7,11.21 7.2,10.47 7.53,9.8z M11.84,9.02l3.15,3.15l0.02,-0.16c0,-1.66 -1.34,-3 -3,-3L11.84,9.02z"
        )
    }

    val WebAsset: ImageVector by lazy {
        vector(
            "WebAsset",
            "M19,4H5C3.89,4 3,4.9 3,6v12c0,1.1 0.89,2 2,2h14c1.1,0 2,-0.9 2,-2V6C21,4.9 20.11,4 19,4z M19,18H5V8h14V18z"
        )
    }

    val ZoomIn: ImageVector by lazy {
        vector(
            "ZoomIn",
            "M15.5,14h-0.79l-0.28,-0.27C15.41,12.59 16,11.11 16,9.5C16,5.91 13.09,3 9.5,3S3,5.91 3,9.5S5.91,16 9.5,16c1.61,0 3.09,-0.59 4.23,-1.57L14,14.71v0.79l5,4.99L20.49,19L15.5,14z M9.5,14C7.01,14 5,11.99 5,9.5S7.01,5 9.5,5S14,7.01 14,9.5S11.99,14 9.5,14z M12,10h-2v2H9v-2H7V9h2V7h1v2h2V10z"
        )
    }

    val ZoomOut: ImageVector by lazy {
        vector(
            "ZoomOut",
            "M15.5,14h-0.79l-0.28,-0.27C15.41,12.59 16,11.11 16,9.5C16,5.91 13.09,3 9.5,3S3,5.91 3,9.5S5.91,16 9.5,16c1.61,0 3.09,-0.59 4.23,-1.57L14,14.71v0.79l5,4.99L20.49,19L15.5,14z M9.5,14C7.01,14 5,11.99 5,9.5S7.01,5 9.5,5S14,7.01 14,9.5S11.99,14 9.5,14z M7,9h5v1H7V9z"
        )
    }

    private fun vector(name: String, pathData: String): ImageVector =
        ImageVector.Builder(
            name = "NexusIcons.$name",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f
        ).addPath(
            pathData = PathParser().parsePathString(pathData).toNodes(),
            fill = SolidColor(Color.Black),
            pathFillType = PathFillType.NonZero
        ).build()
}
