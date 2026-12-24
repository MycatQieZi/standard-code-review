#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""共享文件索引层（性能优化核心）。

解决 8 个检测脚本各自遍历 + 读取 + 去注释的重复 IO 问题：
- 单次 os.walk() 遍历项目树
- 按扩展名分桶（Java/配置文件/其他）
- 惰性计算 strip_comments()，首次调用时缓存
- 多消费者共享，避免重复读取

使用方式：
    from _file_cache import ProjectFiles
    
    pf = ProjectFiles(root, skip_dirs=SKIP_DIRS, code_ext={".java"})
    for rel_path in pf.java_files():
        text = pf.get_text(rel_path)
        stripped = pf.get_stripped(rel_path)
        lines = pf.get_lines(rel_path)

边界：只读，不修改源码。零依赖，Python 3.8+。
"""
import os
import re
from typing import Dict, List, Optional, Set


def strip_comments(s: str) -> str:
    """去掉 Java/C 风格注释但保留换行与偏移。"""
    # 块注释 /* ... */ → 保留换行
    s = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), s, flags=re.S)
    # 行注释 // ... → 删除
    s = re.sub(r"//[^\n]*", "", s)
    return s


class ProjectFiles:
    """一次遍历、一次读取、多消费者共享的文件索引。"""

    def __init__(self, root: str, skip_dirs: Set[str], 
                 code_ext: Optional[Set[str]] = None,
                 conf_ext: Optional[Set[str]] = None,
                 max_bytes: int = 400_000):
        """
        Args:
            root: 项目根目录
            skip_dirs: 跳过的目录名集合（如 {".git", "node_modules", "target"}）
            code_ext: 代码文件扩展名集合（如 {".java", ".py"}）
            conf_ext: 配置文件扩展名集合（如 {".properties", ".yml"}）
            max_bytes: 跳过超过此大小的文件（默认 400KB）
        """
        self.root = os.path.abspath(root)
        self.skip_dirs = skip_dirs
        self.code_ext = code_ext or set()
        self.conf_ext = conf_ext or set()
        self.max_bytes = max_bytes
        
        # 文件存储：rel_path -> {text, lines, stripped, ext, size}
        self._files: Dict[str, Dict] = {}
        self._java_files: List[str] = []
        self._conf_files: List[str] = []
        
        self._scan()

    def _scan(self):
        """单次 os.walk()，按扩展名分桶，记录文件元信息（不立即读取内容）。"""
        for dirpath, dirnames, filenames in os.walk(self.root):
            # 过滤跳过目录
            dirnames[:] = [d for d in dirnames if d not in self.skip_dirs and not d.startswith(".")]
            
            for fn in filenames:
                ext = os.path.splitext(fn)[1].lower()
                full_path = os.path.join(dirpath, fn)
                rel_path = os.path.relpath(full_path, self.root).replace("\\", "/")
                
                # 检查文件大小
                try:
                    size = os.path.getsize(full_path)
                    if size > self.max_bytes:
                        continue
                except OSError:
                    continue
                
                # 按扩展名分桶
                if ext in self.code_ext:
                    self._files[rel_path] = {
                        "full_path": full_path,
                        "ext": ext,
                        "size": size,
                        "text": None,  # 惰性加载
                        "lines": None,
                        "stripped": None,
                    }
                    if ext == ".java":
                        self._java_files.append(rel_path)
                elif ext in self.conf_ext:
                    self._files[rel_path] = {
                        "full_path": full_path,
                        "ext": ext,
                        "size": size,
                        "text": None,
                        "lines": None,
                        "stripped": None,
                    }
                    self._conf_files.append(rel_path)

    def _load_text(self, rel_path: str):
        """惰性加载文件文本内容。"""
        if rel_path not in self._files:
            return
        f = self._files[rel_path]
        if f["text"] is not None:
            return  # 已加载
        
        try:
            with open(f["full_path"], "r", encoding="utf-8", errors="ignore") as fh:
                f["text"] = fh.read()
        except OSError:
            f["text"] = ""

    def get_text(self, rel_path: str) -> str:
        """返回原始文本。"""
        self._load_text(rel_path)
        return self._files.get(rel_path, {}).get("text", "")

    def get_stripped(self, rel_path: str) -> str:
        """返回去注释文本（惰性计算，首次调用时缓存）。"""
        if rel_path not in self._files:
            return ""
        f = self._files[rel_path]
        if f["stripped"] is not None:
            return f["stripped"]
        
        text = self.get_text(rel_path)
        f["stripped"] = strip_comments(text)
        return f["stripped"]

    def get_lines(self, rel_path: str) -> List[str]:
        """返回行列表。"""
        if rel_path not in self._files:
            return []
        f = self._files[rel_path]
        if f["lines"] is not None:
            return f["lines"]
        
        text = self.get_text(rel_path)
        f["lines"] = text.splitlines()
        return f["lines"]

    def java_files(self) -> List[str]:
        """返回所有 .java 文件的 rel_path 列表。"""
        return self._java_files

    def conf_files(self) -> List[str]:
        """返回所有配置文件的 rel_path 列表。"""
        return self._conf_files

    def all_files(self) -> List[str]:
        """返回所有文件的 rel_path 列表。"""
        return list(self._files.keys())

    def get_ext(self, rel_path: str) -> str:
        """返回文件扩展名。"""
        return self._files.get(rel_path, {}).get("ext", "")

    def get_size(self, rel_path: str) -> int:
        """返回文件大小（字节）。"""
        return self._files.get(rel_path, {}).get("size", 0)

    def stats(self) -> Dict[str, int]:
        """返回统计信息。"""
        return {
            "total_files": len(self._files),
            "java_files": len(self._java_files),
            "conf_files": len(self._conf_files),
            "total_size": sum(f["size"] for f in self._files.values()),
        }


# 便捷函数：为特定检测器创建 ProjectFiles 实例
def create_for_java(root: str, skip_dirs: Set[str]) -> ProjectFiles:
    """创建只包含 Java 文件的 ProjectFiles。"""
    return ProjectFiles(root, skip_dirs, code_ext={".java"})


def create_for_config(root: str, skip_dirs: Set[str]) -> ProjectFiles:
    """创建只包含配置文件的 ProjectFiles。"""
    return ProjectFiles(root, skip_dirs, conf_ext={".properties", ".yml", ".yaml", ".xml", ".json"})


def create_for_mixed(root: str, skip_dirs: Set[str], 
                     code_ext: Set[str], conf_ext: Set[str]) -> ProjectFiles:
    """创建包含代码和配置文件的 ProjectFiles。"""
    return ProjectFiles(root, skip_dirs, code_ext=code_ext, conf_ext=conf_ext)
