# fs_tree.py
# 用于 FS-SM9 前向安全方案的时间二叉树、路径映射与私钥栈管理
#
# 说明：
# 1. 时间段 t 按先序遍历映射到深度为 l 的满二叉树节点。
# 2. 路径向量使用字符串 "I0" / "I1" 表示左分支和右分支。
# 3. TreeNode 用于保存某个时间节点的路径和对应私钥分量。
# 4. FS_KeyStack 用于保存当前时间段私钥栈 sk_t = S。
#
# 注意：
# 本文件保持与 sm9.py 的现有调用方式兼容：
# from fs_tree import TreeNode, FS_KeyStack, T2PV


LEFT = "I0"
RIGHT = "I1"


def path_to_str(path_vector):
    """
    将路径向量转换为便于打印和论文展示的字符串。

    示例：
        [] -> "ε"
        ["I0"] -> "I0"
        ["I0", "I1"] -> "I0 -> I1"
    """
    if not path_vector:
        return "ε"
    return " -> ".join(path_vector)


class TreeNode:
    """
    FS-SM9 时间二叉树节点。

    参数：
        path_vector:
            当前节点从根节点出发的路径向量。
            根节点为 []，左分支为 "I0"，右分支为 "I1"。

        key_components:
            当前节点对应的私钥分量。
            在 FS-SM9 中通常为：
                (a0, a1, b_list)
            其中 b_list 对应后续可继续派生的 b_{d+1}, ..., b_l。
    """

    def __init__(self, path_vector, key_components):
        self.path_vector = list(path_vector)
        self.key = key_components
        self.depth = len(self.path_vector)

    def is_leaf(self, max_depth):
        """
        判断当前节点是否为最大深度下的叶子节点。
        """
        return self.depth >= max_depth

    def path_str(self):
        """
        返回当前节点路径的可读字符串。
        """
        return path_to_str(self.path_vector)

    def __repr__(self):
        return f"TreeNode(depth={self.depth}, path={self.path_str()})"


class FS_KeyStack:
    """
    FS-SM9 前向安全私钥栈。

    在 FS-SM9 中，时间段 t 的私钥 sk_t 使用一个栈 S 表示。
    栈顶节点是当前时间段对应的活跃私钥节点；
    栈中其他节点用于后续时间段的私钥派生。

    Update 时：
        1. 弹出当前栈顶节点；
        2. 若该节点不是叶子节点，则派生右子节点和左子节点；
        3. 先压入右子节点，再压入左子节点；
        4. 使得先序遍历下一个时间段对应的节点位于栈顶。
    """

    def __init__(self):
        self.stack = []

    def push(self, node):
        """
        压入节点私钥。
        """
        if not isinstance(node, TreeNode):
            raise TypeError("FS_KeyStack.push() 只能压入 TreeNode 对象")
        self.stack.append(node)

    def pop(self):
        """
        弹出并返回栈顶节点私钥。
        通常用于 Update 算法。
        """
        if self.is_empty():
            raise Exception("私钥栈已空，无法继续演进！")
        return self.stack.pop()

    def get_top(self):
        """
        获取栈顶节点私钥但不弹出。
        通常用于 Decrypt / Decapsulate 算法。
        """
        if self.is_empty():
            raise Exception("私钥栈为空！")
        return self.stack[-1]

    def is_empty(self):
        return len(self.stack) == 0

    def size(self):
        """
        返回当前私钥栈中保存的节点数量。
        """
        return len(self.stack)

    def snapshot_paths(self):
        """
        返回当前栈中所有节点的路径，用于调试和论文实验输出。
        栈底到栈顶顺序。
        """
        return [node.path_vector for node in self.stack]

    def snapshot_path_strings(self):
        """
        返回当前栈中所有节点路径的字符串形式，用于调试输出。
        """
        return [node.path_str() for node in self.stack]

    def __len__(self):
        return len(self.stack)

    def __repr__(self):
        return f"FS_KeyStack(size={len(self.stack)}, paths={self.snapshot_path_strings()})"


def T2PV(t, l):
    """
    Time To Path Vector，时间段到路径向量的映射函数。

    输入：
        t:
            时间段编号，从 0 开始。

        l:
            二叉树最大深度。
            深度为 l 的满二叉树共包含 2^(l+1)-1 个节点。
            因此 t 的合法范围为：
                0 <= t < 2^(l+1)-1

    输出：
        path:
            时间段 t 对应节点的路径向量。
            根节点为 []。
            左分支为 "I0"，右分支为 "I1"。

    映射规则：
        按满二叉树的先序遍历顺序为时间段编号。

    示例：
        当 l = 3 时：
            t = 0  -> []
            t = 1  -> ["I0"]
            t = 2  -> ["I0", "I0"]
            t = 3  -> ["I0", "I0", "I0"]
            t = 4  -> ["I0", "I0", "I1"]
            ...
            t = 14 -> ["I1", "I1", "I1"]
    """
    if not isinstance(t, int):
        raise TypeError("时间段 t 必须是整数")
    if not isinstance(l, int):
        raise TypeError("二叉树深度 l 必须是整数")
    if l < 0:
        raise ValueError("二叉树深度 l 不能为负数")

    max_time_periods = (1 << (l + 1)) - 1

    if t < 0 or t >= max_time_periods:
        raise ValueError(
            f"时间段 t={t} 超出范围。深度 l={l} 的满二叉树支持 0 到 {max_time_periods - 1}。"
        )

    path = []
    current_time = 0
    current_depth = 0

    # 按先序遍历定位 t 所在节点。
    while current_time < t and current_depth < l:
        # 当前节点左子树包含的节点数量：
        # 若当前深度为 current_depth，则左子树高度为 l-current_depth-1，
        # 左子树节点数为 2^(l-current_depth)-1。
        left_subtree_size = (1 << (l - current_depth)) - 1

        if t <= current_time + left_subtree_size:
            # 目标节点位于左子树
            path.append(LEFT)
            current_time += 1
        else:
            # 目标节点位于右子树
            path.append(RIGHT)
            current_time += left_subtree_size + 1

        current_depth += 1

    if current_time != t:
        raise ValueError(
            f"T2PV 映射失败：t={t}, l={l}, current_time={current_time}, path={path}"
        )

    return path


def time_to_path_vector(t, l):
    """
    T2PV 的可读别名。
    """
    return T2PV(t, l)


if __name__ == "__main__":
    tree_depth = 3
    max_time_periods = (1 << (tree_depth + 1)) - 1

    print(
        f"=== 深度为 {tree_depth} 的满二叉树，支持时间段 0 到 {max_time_periods - 1}，共 {max_time_periods} 个节点 ==="
    )

    for time_period in range(max_time_periods):
        path_vector = T2PV(time_period, tree_depth)
        print(
            f"t = {time_period:2d} | path = {path_vector} | display = {path_to_str(path_vector)}"
        )